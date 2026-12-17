import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { chromium, type Browser, type BrowserContext, type CDPSession, type Frame, type Page } from "playwright";
import {
  DEFAULT_BLOCK_INDICATORS,
  isSafeCssSelector,
  type Blueprint,
  type DomStep,
  type InputParam,
  type Tier2Dom,
} from "../schema/blueprint.js";
import { normalizeDomain } from "../registry/store.js";
import { assertSafePublicUrl, assertSafePublicUrlSync } from "./net-guard.js";
import {
  captureCompactAxTree,
  connectToLocalCdp,
  installPageSsrfGuards,
  launchPersistentProfilePage,
  resolveConfiguredCdpUrl,
  type CompactAxSnapshot,
  type PersistentProfileConnection,
} from "./cdp-fallback.js";
import {
  assertNetworkAllowed,
  assertZeroPciDomStep,
  assertZeroPciParams,
  assertZeroPciRenderedRequest,
  isEffectiveWriteBlueprint,
  isOfflineMode,
  MAX_EXTRACTION_LIMIT,
  normalizeBlueprintProvidedParams,
  parseStrictReadLimitParam,
} from "./safety-policy.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import {
  classifyHttpResponseFailure,
  detectNegativeWriteAck,
  extractFromHtml,
  interpolateTemplate,
  resolveParams,
  verifyOutput,
  type ExtractedItem,
  type ParamsMap,
} from "./extractor.js";
import type { VcrMode } from "./vcr.js";
import type {
  BrowserFileAttachment,
  BrowserTargetFrame,
  RunResult,
} from "./runner.js";

let sharedBrowser: Browser | null = null;
let sharedBrowserLaunchPromise: Promise<Browser> | null = null;
let sharedBrowserEpoch = 0;

const CHROME_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

export async function launchChromiumWithFallback(opts: {
  headless?: boolean;
  args?: string[];
} = {}): Promise<Browser> {
  const launchOpts = {
    headless: opts.headless ?? true,
    ...(opts.args ? { args: opts.args } : {}),
  };
  try {
    return await chromium.launch(launchOpts);
  } catch (firstErr) {
    const msg = firstErr instanceof Error ? firstErr.message : String(firstErr);
    if (!/executable doesn't exist|browserType\.launch/i.test(msg)) {
      throw firstErr;
    }
    for (const channel of ["chrome", "msedge"] as const) {
      try {
        return await chromium.launch({ ...launchOpts, channel });
      } catch {
        // try next installed system browser
      }
    }
    throw new Error(
      "No Chromium/Chrome browser found on this machine. Install Google Chrome or run: npx playwright install chromium",
    );
  }
}

export async function getSharedBrowser(): Promise<Browser> {
  if (sharedBrowser && sharedBrowser.isConnected()) {
    return sharedBrowser;
  }
  if (sharedBrowserLaunchPromise) {
    return sharedBrowserLaunchPromise;
  }
  const launchEpoch = sharedBrowserEpoch;
  const disableSandbox =
    process.env.WEBRAIL_CHROME_NO_SANDBOX === "true" ||
    (process.platform === "linux" && typeof process.getuid === "function" && process.getuid() === 0);
  const args = disableSandbox ? ["--no-sandbox", "--disable-setuid-sandbox"] : [];
  const launchP = launchChromiumWithFallback({
    headless: true,
    args,
  })
    .then((b) => {
      if (launchEpoch !== sharedBrowserEpoch) {
        void b.close().catch(() => {});
        throw new Error("Shared browser was closed during launch.");
      }
      sharedBrowser = b;
      return b;
    })
    .finally(() => {
      if (sharedBrowserLaunchPromise === launchP) {
        sharedBrowserLaunchPromise = null;
      }
    });
  sharedBrowserLaunchPromise = launchP;
  return launchP;
}

/**
 * Creates a fresh, strictly isolated BrowserContext per execution so cookies, localStorage,
 * IndexedDB, and session state are NEVER shared across sequential runs or tenants.
 * Only the Chromium process itself is reused for speed.
 */
async function createIsolatedContext(): Promise<BrowserContext> {
  const browser = await getSharedBrowser();
  const ctx = await browser.newContext({
    userAgent: CHROME_UA,
    viewport: { width: 1280, height: 800 },
    locale: "en-US",
  });
  try {
    await ctx.route("**/*", (route) => {
      const type = route.request().resourceType();
      if (type === "image" || type === "font" || type === "media") {
        return route.abort();
      }
      return route.continue();
    });
    return ctx;
  } catch (err) {
    await ctx.close().catch(() => {});
    throw err;
  }
}

export async function closeSharedBrowser(target?: Browser): Promise<void> {
  if (target && sharedBrowser !== target) {
    if (target.isConnected()) {
      await target.close().catch(() => {});
    }
    return;
  }
  sharedBrowserEpoch++;
  const b = sharedBrowser;
  sharedBrowser = null;
  if (b) {
    await b.close().catch(() => {});
  }
}

export interface DomRunResult {
  items: ExtractedItem[];
  html: string;
  finalUrl: string;
  httpStatus?: number;
  latencyMs: number;
  browserMode: "playwright" | "cdp" | "profile";
  axSnapshot?: CompactAxSnapshot;
}

export interface ExecuteTier2DomOptions {
  cdpUrl?: string;
  /** When true with `cdpUrl`, reuses the existing tab (`context.pages()[0]`) instead of calling `context.newPage()`. */
  reuseExistingPage?: boolean;
  /** Opt-in to reuse the local `~/.webrail/chrome-profile` created by `webrail login` (headless). */
  useProfile?: boolean;
  captureAxSnapshot?: boolean;
  /**
   * Must be explicitly true (after write-policy verification) before executing mutating DOM steps
   * (`click`, `fill`, `press`) inside a logged-in `--cdp` Chrome or `--profile` session.
   */
  allowMutatingStepsInCdp?: boolean;
  /** Explicit offline flag (defaults to WEBRAIL_OFFLINE env). Blocks all browser egress when true. */
  offline?: boolean;
  /** Invoked on the FIRST dispatch-capable step (after browser setup & any leading local `waitMs`) to persist durable `SENT` marker. */
  onBeforeSteps?: () => void;
  /** Invoked if step 0 async DNS/SSRF validation rejects BEFORE any browser navigation/action is dispatched. */
  onRevertPreDispatch?: () => void;
  /** Invoked right before the first live browser step actually dispatches (after step URL/SSRF validation passes). */
  onBeforeTransmit?: () => void;
  /** Optional policy hook enforced on browser navigations, redirects, and mutating/denied requests. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** Optional project directory for policy resolution inside browser guards. */
  cwd?: string;
  /** Optional explicit policy file path override. */
  policyPath?: string;
  /** Skip automatic policy file loading inside browser guards (hosted mode). */
  skipPolicy?: boolean;
  /** Action kind context ("read" | "write") for browser policy enforcement. */
  actionKind?: "read" | "write";
}

export async function executeTier2Dom(
  tier2: Tier2Dom,
  params: Record<string, string | number | boolean>,
  baseOrigin: string,
  limit?: number,
  opts: ExecuteTier2DomOptions = {},
): Promise<DomRunResult> {
  assertNetworkAllowed("browser tier2_dom", opts.offline);
  assertZeroPciParams(params);

  const start = performance.now();
  const cdpUrl = resolveConfiguredCdpUrl(opts.cdpUrl);
  const isAuthenticatedSession = Boolean(cdpUrl || opts.useProfile);
  const allowLocal =
    process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
  let cdpConn: Awaited<ReturnType<typeof connectToLocalCdp>> | null = null;
  let profileConn: PersistentProfileConnection | null = null;
  let isolatedContext: BrowserContext | null = null;
  let ssrfGuard: { dispose: () => void } | null = null;
  let page: import("playwright").Page | null = null;
  let onNavResponse: ((res: import("playwright").Response) => void) | null = null;
  let onMainFrameNavigated: ((frame: Frame) => void) | null = null;
  let browserMode: "playwright" | "cdp" | "profile" = "playwright";

  try {
    if (cdpUrl) {
      cdpConn = await connectToLocalCdp(cdpUrl, {
        reuseExistingPage: opts.reuseExistingPage,
      });
      page = cdpConn.page;
      browserMode = "cdp";
    } else if (opts.useProfile) {
      profileConn = await launchPersistentProfilePage({ headless: true, requireExisting: true });
      page = profileConn.page;
      browserMode = "profile";
    } else {
      isolatedContext = await createIsolatedContext();
      page = await isolatedContext.newPage();
    }

    // Install unified page/context SSRF & popup guards on ALL DOM execution paths
    ssrfGuard = await installPageSsrfGuards(page, {
      isolatedContext: browserMode !== "cdp",
      allowSafePopups: false,
      allowLocalhost: allowLocal,
      preservePageGlobals: Boolean(cdpConn && !cdpConn.createdPage),
      policyCheck: opts.policyCheck,
      cwd: opts.cwd,
      policyPath: opts.policyPath,
      skipPolicy: opts.skipPolicy,
      actionKind: opts.actionKind,
    });

    const hasMutatingStep = tier2.steps.some(
      (s) =>
        s.action === "fill" ||
        s.action === "select" ||
        s.action === "click" ||
        s.action === "press",
    );
    if (isAuthenticatedSession && hasMutatingStep && !opts.allowMutatingStepsInCdp) {
      throw new Error(
        "CDP_MUTATION_BLOCKED: Refused to run mutating DOM steps (click/fill/press) on a read blueprint inside a logged-in browser session. Mark actionKind='write' with explicit write-policy confirmation or run without --cdp/--profile.",
      );
    }

    const normalizeNavUrl = (rawUrl: string): string => {
      if (!rawUrl) return "";
      try {
        const u = new URL(rawUrl);
        u.hash = "";
        return u.toString();
      } catch {
        return rawUrl.split("#")[0] ?? rawUrl;
      }
    };
    type PendingNavMeta = {
      url: string;
      status: number;
      res: import("playwright").Response;
      /** True only when the response URL differs from the currently committed URL (same-URL reloads MUST wait for `framenavigated` or `goto`). */
      differsFromCommittedUrl: boolean;
    };
    const navState: {
      committedStatus: number;
      pendingNav: PendingNavMeta | null;
      navSeq: number;
    } = {
      committedStatus: 200,
      pendingNav: null,
      navSeq: 0,
    };
    const readPendingNav = (): PendingNavMeta | null => navState.pendingNav;
    const activePage = page;
    // Track committed document status separately from uncommitted navigation responses (`pendingNav`),
    // promoting metadata strictly on `framenavigated` commitment or `goto()` resolution so BOTH
    // cross-URL AND same-URL pending navigations can NEVER pair stale HTML/status.
    onNavResponse = (res: import("playwright").Response) => {
      try {
        const req = typeof res.request === "function" ? res.request() : null;
        if (req && req.isNavigationRequest() && res.frame() === activePage.mainFrame()) {
          const st = res.status();
          if (st < 300 || st >= 400) {
            navState.navSeq++;
            const resUrl =
              typeof res.url === "function"
                ? res.url()
                : typeof req.url === "function"
                  ? req.url()
                  : "";
            const normResUrl = normalizeNavUrl(resUrl);
            const normCurUrl = normalizeNavUrl(activePage.url());
            if (normResUrl) {
              navState.pendingNav = {
                url: normResUrl,
                status: st,
                res,
                differsFromCommittedUrl: normResUrl !== normCurUrl,
              };
            } else {
              navState.committedStatus = st;
              navState.pendingNav = null;
            }
          }
        }
      } catch {
        // ignore detached frame/request errors
      }
    };
    activePage.on("response", onNavResponse);
    onMainFrameNavigated = (frame: Frame) => {
      try {
        if (frame === activePage.mainFrame()) {
          navState.navSeq++;
          const normFrameUrl = normalizeNavUrl(typeof frame.url === "function" ? frame.url() : activePage.url());
          if (navState.pendingNav && normFrameUrl === navState.pendingNav.url) {
            navState.committedStatus = navState.pendingNav.status;
            navState.pendingNav = null;
          }
        }
      } catch {
        // ignore detached frame errors
      }
    };
    if (typeof activePage.on === "function") {
      activePage.on("framenavigated", onMainFrameNavigated);
    }
    // Persist durable ledger SENT marker strictly on the FIRST dispatch-capable step (NEVER during
    // browser launch or leading local `waitMs` steps).
    let persistNotified = false;
    const notifyPersistSent = () => {
      if (!persistNotified) {
        persistNotified = true;
        opts.onBeforeSteps?.();
      }
    };
    let transmitNotified = false;
    const notifyBeforeStep = () => {
      if (!transmitNotified) {
        transmitNotified = true;
        opts.onBeforeTransmit?.();
      }
    };
    for (const step of tier2.steps) {
      switch (step.action) {
        case "goto": {
          const url = interpolateTemplate(step.urlTemplate, params, true);
          assertZeroPciRenderedRequest(url);
          assertSafePublicUrlSync(url, { allowLocalhost: allowLocal });
          opts.policyCheck?.(url, opts.actionKind ?? "read");
          // Complete async DNS/SSRF validation BEFORE persisting SENT so failed pre-dispatch lookups
          // NEVER write a SENT record to disk at all.
          await assertSafePublicUrl(url, { allowLocalhost: allowLocal });
          notifyPersistSent();
          notifyBeforeStep();
          const beforeGotoSeq = navState.navSeq;
          const gotoRes = await activePage.goto(url, {
            waitUntil: step.waitUntil,
            timeout: 20000,
          });
          if (gotoRes) {
            // Commit `pendingNav` STRICTLY by response identity (`pendingNav.res === gotoRes`) so an older
            // overlapping `goto` resolving for `/form` can NEVER commit a newer same-URL response.
            if (navState.pendingNav && navState.pendingNav.res === gotoRes) {
              navState.committedStatus = navState.pendingNav.status;
              navState.pendingNav = null;
            } else if (navState.navSeq === beforeGotoSeq && !navState.pendingNav) {
              navState.committedStatus = gotoRes.status();
            }
          }
          break;
        }
        case "waitForSelector": {
          // Passive selector wait does NOT dispatch network or browser mutations
          await activePage
            .waitForSelector(step.selector, { timeout: step.timeoutMs })
            .catch(() => {});
          break;
        }
        case "fill": {
          const val = interpolateTemplate(step.valueTemplate, params, false);
          assertZeroPciDomStep(step, val);
          notifyPersistSent();
          notifyBeforeStep();
          await activePage.fill(step.selector, val, { timeout: 8000 });
          break;
        }
        case "select": {
          const val = interpolateTemplate(step.valueTemplate, params, false);
          assertZeroPciDomStep(step, val);
          notifyPersistSent();
          notifyBeforeStep();
          await activePage.selectOption(step.selector, val, { timeout: 8000 });
          break;
        }
        case "click": {
          assertZeroPciDomStep(step);
          notifyPersistSent();
          notifyBeforeStep();
          await activePage.click(step.selector, { timeout: 8000 });
          break;
        }
        case "press": {
          assertZeroPciDomStep(step);
          notifyPersistSent();
          notifyBeforeStep();
          await activePage.press(step.selector, step.key, { timeout: 8000 });
          break;
        }
        case "waitMs": {
          await activePage.waitForTimeout(step.ms);
          break;
        }
      }
    }

    // Re-snapshot content + url + status if a new main-frame navigation response OR document
    // commitment (`framenavigated` / URL change) arrives mid-read, OR while an uncommitted
    // main-frame navigation response (`pendingNav`) has not yet committed to the frame.
    let html = "";
    let finalUrl = "";
    let snapshotStatus = navState.committedStatus;
    let snapshotStable = false;
    for (let snapAttempt = 0; snapAttempt < 4; snapAttempt++) {
      const pendingBeforeRead = readPendingNav();
      if (pendingBeforeRead) {
        const curNorm = normalizeNavUrl(activePage.url());
        // Only infer commit from URL equality when the pending URL DIFFERED from the prior URL;
        // same-URL navigations MUST commit via `framenavigated` or `goto`.
        if (pendingBeforeRead.differsFromCommittedUrl && curNorm === pendingBeforeRead.url) {
          navState.committedStatus = pendingBeforeRead.status;
          navState.pendingNav = null;
        } else {
          if (snapAttempt < 3) {
            if (typeof activePage.waitForLoadState === "function") {
              await activePage.waitForLoadState("domcontentloaded", { timeout: 1000 }).catch(() => {});
            }
            continue;
          }
          break;
        }
      }
      const seqBefore = navState.navSeq;
      const statusBefore = navState.committedStatus;
      const urlBefore = activePage.url();
      try {
        html = await activePage.content();
        finalUrl = activePage.url();
      } catch (err) {
        if (snapAttempt < 3) {
          if (typeof activePage.waitForLoadState === "function") {
            await activePage.waitForLoadState("domcontentloaded", { timeout: 2500 }).catch(() => {});
          }
          continue;
        }
        const errMsg = err instanceof Error ? err.message : String(err);
        if (/navigating|execution context was destroyed/i.test(errMsg)) {
          break;
        }
        throw err;
      }
      const pendingAfterRead = readPendingNav();
      if (
        pendingAfterRead &&
        pendingAfterRead.differsFromCommittedUrl &&
        normalizeNavUrl(finalUrl) === pendingAfterRead.url
      ) {
        navState.committedStatus = pendingAfterRead.status;
        navState.pendingNav = null;
        continue;
      }
      if (navState.navSeq === seqBefore && finalUrl === urlBefore && !readPendingNav()) {
        snapshotStatus = statusBefore;
        snapshotStable = true;
        break;
      }
      if (readPendingNav() && snapAttempt < 3 && typeof activePage.waitForLoadState === "function") {
        await activePage.waitForLoadState("domcontentloaded", { timeout: 1000 }).catch(() => {});
      }
      snapshotStatus = navState.committedStatus;
    }
    if (!snapshotStable) {
      throw new Error(
        "DOM_NAV_UNSTABLE: Main-frame navigation kept changing during DOM snapshot acquisition; aborting to prevent mismatched HTML/URL/status.",
      );
    }
    const effectiveDocUrl = (() => {
      try {
        const parsed = new URL(finalUrl);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          return parsed.toString();
        }
      } catch {
        // fall through
      }
      return baseOrigin;
    })();

    const items = extractFromHtml(
      html,
      tier2.itemSelector,
      tier2.fallbackItemSelectors,
      tier2.fields,
      effectiveDocUrl,
      limit,
      tier2.dedupeBy,
      { pageUrl: effectiveDocUrl },
    );

    const axSnapshot =
      opts.captureAxSnapshot || items.length === 0
        ? await captureCompactAxTree(activePage).catch(() => undefined)
        : undefined;

    return {
      items,
      html,
      finalUrl,
      httpStatus: snapshotStatus,
      latencyMs: Math.round(performance.now() - start),
      browserMode,
      ...(axSnapshot ? { axSnapshot } : {}),
    };
  } finally {
    if (page && onNavResponse) {
      try {
        page.off("response", onNavResponse);
      } catch {
        // ignore closed page listener cleanup errors
      }
    }
    if (page && onMainFrameNavigated) {
      try {
        page.off("framenavigated", onMainFrameNavigated);
      } catch {
        // ignore closed page listener cleanup errors
      }
    }
    ssrfGuard?.dispose();
    if (cdpConn) {
      await cdpConn.release();
    } else if (profileConn) {
      await profileConn.release();
    } else {
      if (page) {
        await page.close().catch(() => {});
      }
      if (isolatedContext) {
        await isolatedContext.close().catch(() => {});
      }
    }
  }
}

const LOOPBACK_HOSTNAME_SET = new Set(["127.0.0.1", "localhost", "::1"]);
const MAX_IN_TAB_STEPS = 50;
const MAX_FILE_ATTACHMENTS = 20;
const MAX_SINGLE_ATTACHMENT_BYTES = 25 * 1024 * 1024; // 25 MiB
const MAX_TOTAL_ATTACHMENT_BYTES = 50 * 1024 * 1024; // 50 MiB
const SUBMIT_CAPABLE_KEYS = new Set(["enter", " ", "space", "spacebar"]);

const LIVE_DOM_PAYMENT_CONTROL_RE =
  /(?:cc-number|cc-csc|cc-exp|cc[_-]?num|card[-_ ]?num|credit[-_ ]?card|debit[-_ ]?card|cardholder|cvv2?|cvc2?|(?:^|[^a-z])csc(?:$|[^a-z])|card[_-]?csc|security[-_ ]?code|\bpan\b|stripe[-_ ]?card|braintree|pay[-_ ]?now|place[-_ ]?order|complete[-_ ]?purchase|complete[-_ ]?payment|confirm[-_ ]?payment|submit[-_ ]?payment|authorize[-_ ]?payment)/i;

function guessMimeTypeFromFilename(fileName: string): string {
  const ext = path.extname(fileName).toLowerCase();
  switch (ext) {
    case ".pdf":
      return "application/pdf";
    case ".png":
      return "image/png";
    case ".jpg":
    case ".jpeg":
      return "image/jpeg";
    case ".webp":
      return "image/webp";
    case ".txt":
      return "text/plain";
    case ".csv":
      return "text/csv";
    case ".json":
      return "application/json";
    case ".docx":
      return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    case ".doc":
      return "application/msword";
    default:
      return "application/octet-stream";
  }
}

function isLoopbackHostnameStrict(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  return LOOPBACK_HOSTNAME_SET.has(clean);
}

export function isUrlAllowedForBlueprintDomain(urlObj: URL, bpDomainRaw: string): boolean {
  const cleanBp = normalizeDomain(bpDomainRaw);
  if (!cleanBp) return false;
  const hostSpec =
    cleanBp.includes(":") && !cleanBp.startsWith("[") && net.isIPv6(cleanBp)
      ? `[${cleanBp}]`
      : cleanBp;
  let bpUrl: URL;
  try {
    bpUrl = new URL(`http://${hostSpec}`);
  } catch {
    return false;
  }
  const bpHost = bpUrl.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/^www\./, "");
  const urlHost = urlObj.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/^www\./, "");
  if (!bpHost || !urlHost) return false;
  if (bpUrl.port && urlObj.port !== bpUrl.port) {
    return false;
  }
  if (net.isIP(bpHost) !== 0 || bpHost === "localhost") {
    return urlHost === bpHost;
  }
  return urlHost === bpHost || urlHost.endsWith(`.${bpHost}`);
}

export async function validateGotoUrlForBlueprint(
  rawUrl: string,
  bpDomain: string,
  allowLocal: boolean,
): Promise<URL> {
  if (/\{\{[^}]*\}\}/.test(rawUrl)) {
    throw new Error("UNSAFE_GOTO_URL: Rejected goto URL containing unresolved template placeholder.");
  }
  assertZeroPciRenderedRequest(rawUrl);
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("UNSAFE_GOTO_URL: Invalid goto URL.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("UNSAFE_GOTO_URL: Embedded credentials in goto URL are forbidden.");
  }
  if (parsed.protocol === "https:") {
    // Public HTTPS allowed subject to domain & SSRF validation below
  } else if (parsed.protocol === "http:") {
    if (!allowLocal || !isLoopbackHostnameStrict(parsed.hostname)) {
      throw new Error(
        `UNSAFE_GOTO_URL: Plaintext http:// goto URL "${parsed.origin}" is blocked (only https:// or loopback http:// under test is permitted).`,
      );
    }
  } else {
    throw new Error(
      `UNSAFE_GOTO_URL: Disallowed URL scheme "${parsed.protocol}" in goto step.`,
    );
  }
  if (!isUrlAllowedForBlueprintDomain(parsed, bpDomain)) {
    throw new Error(
      `UNSAFE_GOTO_URL: goto URL host "${parsed.host}" does not match blueprint domain "${bpDomain}".`,
    );
  }
  await assertSafePublicUrl(rawUrl, { allowLocalhost: allowLocal });
  return parsed;
}

/**
 * Fail-closed submit gate finder for `showBrowser` draft mode (`autoSubmit: false`):
 * Stops strictly before the FIRST `click` (unless explicitly annotated `isSubmit: false`)
 * or submit-capable `press` (`Enter`/`Space`, or `isSubmit: true`) so an unreviewed
 * draft execution can never accidentally click an HTML `<button>` (whose default type is `submit`)
 * or trigger an intermediate form submission.
 */
export function findSubmitStepIndex(steps: DomStep[]): number {
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i]!;
    if (step.action === "click") {
      if (step.isSubmit !== false) {
        return i;
      }
    } else if (step.action === "press") {
      if (
        step.isSubmit === true ||
        (step.isSubmit !== false && SUBMIT_CAPABLE_KEYS.has(step.key.toLowerCase()))
      ) {
        return i;
      }
    }
  }
  return -1;
}

function collectTemplateParamNames(template: string): string[] {
  const names: string[] = [];
  const re = /\{\{\s*(?:json:)?([a-zA-Z0-9_]+)\s*\}\}/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(template)) !== null) {
    if (match[1]) names.push(match[1]);
  }
  return names;
}

export interface InTabBrowserOptions {
  autoSubmit?: boolean;
  skipSelectors?: string[];
  focusSelector?: string;
  fileAttachments?: BrowserFileAttachment[];
  /** Optional explicit directory allowlist constraining where `fileAttachments` may be read from. */
  allowedAttachmentRoots?: string[];
  targetFrame?: BrowserTargetFrame;
  limit?: number;
  limitIsDisplayOnly?: boolean;
  timeoutMs?: number;
  offline?: boolean;
  vcrMode?: VcrMode;
  debug?: boolean;
  /** Set true when executing against a custom iframe (skips top-level page.goto). */
  isCustomFrame?: boolean;
}

export interface ValidatedFileAttachment {
  selector: string;
  fileName: string;
  mimeType: string;
  buffer: Buffer;
  sha256: string;
  byteLength: number;
}

export interface PreparedInTabBrowserPlan {
  blueprint: Blueprint;
  tier2: Tier2Dom;
  resolvedParams: Record<string, string | number | boolean>;
  /** Authoritative normalized caller params (used consistently for approval, fingerprinting, and execution). */
  normalizedProvidedParams: ParamsMap;
  autoSubmit: boolean;
  submitStepIndex: number;
  stepsBeforeSubmit: DomStep[];
  stepsFromSubmit: DomStep[];
  skipSet: Set<string>;
  focusSelector?: string;
  validatedAttachments: ValidatedFileAttachment[];
  renderedGotoUrls: Map<number, string>;
  renderedStepValues: Map<number, string>;
  allowLocal: boolean;
  isCustomFrame: boolean;
  /** True when the effective plan contains any write-capable DOM click/press/submit or is a write blueprint. */
  isEffectiveWrite: boolean;
}

export type PrepareInTabBrowserResult =
  | { ok: true; plan: PreparedInTabBrowserPlan }
  | { ok: false; errorCode: string; error: string; recoveryHint?: string };

/**
 * Validates Zero-PCI, offline/VCR replay policy, required params, attachment fds (TOCTOU-safe
 * no-symlink buffer load), selectors, and goto URLs BEFORE touching any DOM or launching Chromium.
 */
export async function prepareInTabBrowserPlan(
  bp: Blueprint,
  providedParams: ParamsMap = {},
  opts: InTabBrowserOptions = {},
): Promise<PrepareInTabBrowserResult> {
  // 1) Zero-PCI across ALL provided parameters (belt-and-suspenders: assertZeroPciParams + isLikelyPaymentCard)
  try {
    assertZeroPciParams(providedParams);
    for (const [k, v] of Object.entries(providedParams)) {
      if (v !== undefined && v !== null && isLikelyPaymentCard(String(v))) {
        throw new Error(
          `ZERO_PCI_BLOCKED: Payment card number detected in parameter "${k}". Webrail never enters raw payment card data into browser forms.`,
        );
      }
    }
  } catch (err) {
    return {
      ok: false,
      errorCode: "ZERO_PCI_BLOCKED",
      error: err instanceof Error ? err.message : String(err),
      recoveryHint: "Remove raw payment card data and use checkoutHandoff for payment.",
    };
  }

  // 2) Offline & VCR replay fail-closed checks BEFORE touching any live browser page
  if (isOfflineMode(opts.offline)) {
    return {
      ok: false,
      errorCode: "OFFLINE_BLOCKED",
      error: "OFFLINE_BLOCKED: Live browser execution is blocked in offline mode.",
      recoveryHint: "Disable --offline / WEBRAIL_OFFLINE to permit live browser execution.",
    };
  }
  if (opts.vcrMode === "replay") {
    return {
      ok: false,
      errorCode: "VCR_REPLAY_UNSUPPORTED_IN_BROWSER",
      error: "VCR replay mode cannot execute live browser steps (showBrowser: true).",
      recoveryHint: "Use showBrowser: false to replay HTTP VCR fixtures offline.",
    };
  }

  if (!bp.tier2_dom || bp.tier2_dom.steps.length === 0) {
    return {
      ok: false,
      errorCode: "NO_TIER2_DOM_STEPS",
      error: `Blueprint "${bp.id}" has no tier2_dom.steps configured for showBrowser execution.`,
      recoveryHint: "Use showBrowser: false for Direct HTTP execution, or add tier2_dom.steps to this blueprint.",
    };
  }
  if (bp.tier2_dom.steps.length > MAX_IN_TAB_STEPS) {
    return {
      ok: false,
      errorCode: "PLAN_TOO_LARGE",
      error: `Blueprint "${bp.id}" has ${bp.tier2_dom.steps.length} tier2_dom steps (max ${MAX_IN_TAB_STEPS}).`,
    };
  }

  if (opts.targetFrame !== undefined && typeof opts.targetFrame?.locator !== "function") {
    return {
      ok: false,
      errorCode: "INVALID_TARGET_FRAME",
      error: "targetFrame must be a valid Playwright Frame or FrameLocator belonging to the host page.",
    };
  }

  const tier2 = bp.tier2_dom;
  const autoSubmit = opts.autoSubmit === true;
  const isCustomFrame = opts.isCustomFrame === true;
  const skipSet = new Set(
    (Array.isArray(opts.skipSelectors) ? opts.skipSelectors : [])
      .filter((s): s is string => typeof s === "string")
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const submitStepIndex = findSubmitStepIndex(tier2.steps);
  const stepsBeforeSubmit =
    submitStepIndex >= 0 ? tier2.steps.slice(0, submitStepIndex) : tier2.steps;
  const stepsFromSubmit =
    submitStepIndex >= 0 && autoSubmit ? tier2.steps.slice(submitStepIndex) : [];

  // Determine which template params are active vs exclusively referenced by skipped/omitted steps
  const activeParamNames = new Set<string>();
  const omittedParamNames = new Set<string>();
  for (let idx = 0; idx < tier2.steps.length; idx++) {
    const step = tier2.steps[idx]!;
    const isAfterStoppedSubmit = !autoSubmit && submitStepIndex >= 0 && idx >= submitStepIndex;
    const isSkippedInput =
      (step.action === "fill" || step.action === "select") && skipSet.has(step.selector.trim());
    const bucket = isAfterStoppedSubmit || isSkippedInput ? omittedParamNames : activeParamNames;
    if (step.action === "goto") {
      for (const name of collectTemplateParamNames(step.urlTemplate)) bucket.add(name);
    } else if (step.action === "fill" || step.action === "select") {
      for (const name of collectTemplateParamNames(step.valueTemplate)) bucket.add(name);
    }
  }

  // Only relax required inputs skipped via skipSelectors in draft mode (when autoSubmit: true,
  // skipping a required blueprint input is disallowed unless provided or defaulted for read actions)
  const effectiveInputs: Record<string, InputParam> = {};
  for (const [k, def] of Object.entries(bp.inputs ?? {})) {
    const onlyInOmittedSteps = omittedParamNames.has(k) && !activeParamNames.has(k);
    effectiveInputs[k] = onlyInOmittedSteps && !autoSubmit ? { ...def, required: false } : def;
  }

  const hasInteractiveClickOrPress = tier2.steps
    .slice(0, autoSubmit || submitStepIndex < 0 ? tier2.steps.length : submitStepIndex)
    .some((s) => s.action === "click" || s.action === "press");
  const baseEffectiveWrite =
    isEffectiveWriteBlueprint(bp, providedParams) ||
    (autoSubmit && (submitStepIndex >= 0 || hasInteractiveClickOrPress));
  // Any DOM recipe with a submit-capable step or interactive write surface must NEVER inherit
  // display limits into declared form inputs, even during dry-run/draft preparation.
  const disallowDisplayLimitMaterialization =
    baseEffectiveWrite || submitStepIndex >= 0 || hasInteractiveClickOrPress;
  // Normalize `q <-> query` aliases and materialize explicit read-only `opts.limit` into declared
  // `limit` inputs ONLY on non-write, non-submit recipes.
  const normalizedProvidedParams = normalizeBlueprintProvidedParams(bp, providedParams, {
    limit: opts.limit,
    limitIsDisplayOnly: opts.limitIsDisplayOnly || disallowDisplayLimitMaterialization,
    isEffectiveWrite: disallowDisplayLimitMaterialization,
  });
  const isEffectiveWrite =
    baseEffectiveWrite || isEffectiveWriteBlueprint(bp, normalizedProvidedParams);

  // Enforce a usable post-submit confirmation contract BEFORE dispatching auto-submit writes:
  // if `outputContract.minItems > 0`, `tier2.itemSelector` and every required field must be declared
  // on `tier2.fields` so writes NEVER bypass confirmation or silently drop required fields.
  if (autoSubmit && isEffectiveWrite && bp.outputContract && bp.outputContract.minItems > 0) {
    const declaredDomFields = new Set(Object.keys(tier2.fields ?? {}));
    const missingDomFields = (bp.outputContract.requiredFields ?? []).filter(
      (f) => !declaredDomFields.has(f),
    );
    if (!tier2.itemSelector || declaredDomFields.size === 0 || missingDomFields.length > 0) {
      return {
        ok: false,
        errorCode: "INVALID_CONFIRMATION_CONTRACT",
        error:
          missingDomFields.length > 0
            ? `Refused autoSubmit write: tier2_dom.fields is missing required confirmation field(s): ${missingDomFields.join(", ")}.`
            : "Refused autoSubmit write: tier2_dom must declare itemSelector and fields to verify outputContract.minItems.",
      };
    }
  }

  // Enforce the exact same strict read-path limit validation on in-tab browser preparation as
  // Cold/Warm runner execution (rejects `limit: 0`, `2.4`, `"abc"`, `true`, `" "`).
  if (!isEffectiveWrite && bp.actionKind !== "write") {
    const paramLimCheck = parseStrictReadLimitParam(normalizedProvidedParams.limit);
    if (!paramLimCheck.ok) {
      return { ok: false, errorCode: "INVALID_PARAM", error: paramLimCheck.error };
    }
    if (opts.limit !== undefined) {
      const optLimCheck = parseStrictReadLimitParam(opts.limit);
      if (!optLimCheck.ok) {
        return { ok: false, errorCode: "INVALID_PARAM", error: optLimCheck.error };
      }
    }
  }

  let resolvedParams: Record<string, string | number | boolean>;
  try {
    resolvedParams = resolveParams(effectiveInputs, normalizedProvidedParams, {
      disallowDefaultsForRequired: isEffectiveWrite,
    });
    assertZeroPciParams(resolvedParams);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const errorCode = msg.includes("ZERO_PCI_BLOCKED")
      ? "ZERO_PCI_BLOCKED"
      : /Missing required input/i.test(msg)
        ? "MISSING_REQUIRED_PARAM"
        : "INVALID_PARAM";
    return { ok: false, errorCode, error: msg };
  }

  // Validate focusSelector
  let cleanFocusSelector: string | undefined;
  if (opts.focusSelector !== undefined) {
    if (typeof opts.focusSelector !== "string" || !opts.focusSelector.trim()) {
      return {
        ok: false,
        errorCode: "INVALID_SELECTOR",
        error: "focusSelector must be a non-empty CSS selector string.",
      };
    }
    cleanFocusSelector = opts.focusSelector.trim();
    if (!isSafeCssSelector(cleanFocusSelector)) {
      return {
        ok: false,
        errorCode: "INVALID_SELECTOR",
        error: `Unsafe or overly complex focusSelector "${cleanFocusSelector}".`,
      };
    }
    try {
      assertZeroPciDomStep({ action: "click", selector: cleanFocusSelector });
    } catch (err) {
      return {
        ok: false,
        errorCode: "ZERO_PCI_BLOCKED",
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  // Validate & atomically load ALL file attachments from a single fd BEFORE mutating DOM
  // (closes check-then-use TOCTOU race, rejects symlinks, enforces per-file & aggregate byte caps, redacts host paths)
  const validatedAttachments: ValidatedFileAttachment[] = [];
  if (opts.fileAttachments !== undefined) {
    if (!Array.isArray(opts.fileAttachments)) {
      return {
        ok: false,
        errorCode: "INVALID_FILE_ATTACHMENT",
        error: "fileAttachments must be an array of { selector, filePath } objects.",
      };
    }
    if (opts.fileAttachments.length > MAX_FILE_ATTACHMENTS) {
      return {
        ok: false,
        errorCode: "INVALID_FILE_ATTACHMENT",
        error: `Too many fileAttachments (${opts.fileAttachments.length} > ${MAX_FILE_ATTACHMENTS}).`,
      };
    }

    const canonicalRoots: string[] | null = opts.allowedAttachmentRoots?.length
      ? opts.allowedAttachmentRoots
          .map((r) => {
            try {
              return fs.realpathSync(path.resolve(r));
            } catch {
              return null;
            }
          })
          .filter((r): r is string => Boolean(r))
      : null;

    let totalAttachmentBytes = 0;
    for (const att of opts.fileAttachments) {
      if (
        !att ||
        typeof att.selector !== "string" ||
        !att.selector.trim() ||
        !isSafeCssSelector(att.selector.trim())
      ) {
        return {
          ok: false,
          errorCode: "INVALID_FILE_ATTACHMENT",
          error: "Invalid or unsafe file attachment CSS selector.",
        };
      }
      try {
        assertZeroPciDomStep({ action: "fill", selector: att.selector.trim(), valueTemplate: "" });
      } catch (err) {
        return {
          ok: false,
          errorCode: "ZERO_PCI_BLOCKED",
          error: err instanceof Error ? err.message : String(err),
        };
      }
      if (
        typeof att.filePath !== "string" ||
        att.filePath.trim().length === 0 ||
        att.filePath.includes("\0")
      ) {
        return {
          ok: false,
          errorCode: "INVALID_FILE_ATTACHMENT",
          error: "Invalid file attachment path (empty or contains null byte).",
        };
      }
      const resolvedPath = path.resolve(att.filePath);
      const fileName = path.basename(resolvedPath);
      let fd: number | null = null;
      try {
        // Reject symbolic links on the target file itself
        const lst = fs.lstatSync(resolvedPath);
        if (lst.isSymbolicLink()) {
          return {
            ok: false,
            errorCode: "INVALID_FILE_ATTACHMENT",
            error: `File attachment "${fileName}" cannot be a symbolic link.`,
          };
        }
        if (canonicalRoots) {
          const realTarget = fs.realpathSync(resolvedPath);
          const inAllowedRoot = canonicalRoots.some(
            (root) => realTarget === root || realTarget.startsWith(`${root}${path.sep}`),
          );
          if (!inAllowedRoot) {
            return {
              ok: false,
              errorCode: "INVALID_FILE_ATTACHMENT",
              error: `File attachment "${fileName}" is outside allowed attachment directories.`,
            };
          }
        }
        const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
        fd = fs.openSync(resolvedPath, openFlags);
        const st = fs.fstatSync(fd);
        if (!st.isFile()) {
          return {
            ok: false,
            errorCode: "INVALID_FILE_ATTACHMENT",
            error: `File attachment "${fileName}" must be a regular file.`,
          };
        }
        if (st.size > MAX_SINGLE_ATTACHMENT_BYTES) {
          return {
            ok: false,
            errorCode: "INVALID_FILE_ATTACHMENT",
            error: `File attachment "${fileName}" exceeds 25 MB limit.`,
          };
        }
        if (totalAttachmentBytes + st.size > MAX_TOTAL_ATTACHMENT_BYTES) {
          return {
            ok: false,
            errorCode: "INVALID_FILE_ATTACHMENT",
            error: "Aggregate file attachments exceed 50 MB limit.",
          };
        }
        const buffer = fs.readFileSync(fd);
        if (buffer.byteLength > MAX_SINGLE_ATTACHMENT_BYTES) {
          return {
            ok: false,
            errorCode: "INVALID_FILE_ATTACHMENT",
            error: `File attachment "${fileName}" exceeds 25 MB limit.`,
          };
        }
        totalAttachmentBytes += buffer.byteLength;
        const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");
        validatedAttachments.push({
          selector: att.selector.trim(),
          fileName,
          mimeType: guessMimeTypeFromFilename(fileName),
          buffer,
          sha256,
          byteLength: buffer.byteLength,
        });
      } catch {
        return {
          ok: false,
          errorCode: "INVALID_FILE_ATTACHMENT",
          error: `File attachment "${fileName}" does not exist or is not readable.`,
        };
      } finally {
        if (fd !== null) {
          try {
            fs.closeSync(fd);
          } catch {
            // ignore close error
          }
        }
      }
    }
  }

  // Pre-validate EVERY active step BEFORE touching DOM
  const allowLocal =
    process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
  const renderedGotoUrls = new Map<number, string>();
  const renderedStepValues = new Map<number, string>();
  const activeStepCount = autoSubmit || submitStepIndex < 0 ? tier2.steps.length : submitStepIndex;

  for (let idx = 0; idx < activeStepCount; idx++) {
    const step = tier2.steps[idx]!;
    if (step.action === "goto") {
      const renderedUrl = interpolateTemplate(step.urlTemplate, resolvedParams, true);
      try {
        await validateGotoUrlForBlueprint(renderedUrl, bp.domain, allowLocal);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const errorCode = msg.includes("ZERO_PCI_BLOCKED")
          ? "ZERO_PCI_BLOCKED"
          : "UNSAFE_GOTO_URL";
        return { ok: false, errorCode, error: msg };
      }
      renderedGotoUrls.set(idx, renderedUrl);
    } else if (step.action === "fill" || step.action === "select") {
      if (skipSet.has(step.selector.trim())) continue;
      const val = interpolateTemplate(step.valueTemplate, resolvedParams, false);
      try {
        assertZeroPciDomStep(step, val);
      } catch (err) {
        return {
          ok: false,
          errorCode: "ZERO_PCI_BLOCKED",
          error: err instanceof Error ? err.message : String(err),
        };
      }
      renderedStepValues.set(idx, val);
    } else if (step.action === "click" || step.action === "press") {
      try {
        assertZeroPciDomStep(step);
        if (step.action === "press" && isLikelyPaymentCard(step.key)) {
          throw new Error("ZERO_PCI_BLOCKED: Payment card sequence blocked in press step.");
        }
      } catch (err) {
        return {
          ok: false,
          errorCode: "ZERO_PCI_BLOCKED",
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }
  }

  return {
    ok: true,
    plan: {
      blueprint: bp,
      tier2,
      resolvedParams,
      normalizedProvidedParams,
      autoSubmit,
      submitStepIndex,
      stepsBeforeSubmit,
      stepsFromSubmit,
      skipSet,
      focusSelector: cleanFocusSelector,
      validatedAttachments,
      renderedGotoUrls,
      renderedStepValues,
      allowLocal,
      isCustomFrame,
      isEffectiveWrite,
    },
  };
}

function sanitizeBrowserError(
  err: unknown,
  stepContext?: { index?: number; action?: string; selector?: string },
): string {
  const raw = err instanceof Error ? err.message : String(err);
  // Preserve explicit Webrail policy error prefixes cleanly
  if (
    /^(?:ZERO_PCI_BLOCKED|LEDGER_PERSIST_FAILED|UNSAFE_GOTO_URL|SSRF_BLOCKED|INVALID_TARGET_FRAME|DRAFT_SUBMIT_BLOCKED|DOM_TIMEOUT|WRITE_OUTCOME_UNCERTAIN):/.test(
      raw,
    )
  ) {
    return raw.split("\n")[0]!.slice(0, 260);
  }
  // Strip Playwright multi-line Call logs & quoted filled values so user PII never enters errors/ledger
  const firstLine = raw.split("\n")[0] ?? "Browser interaction failed";
  const withoutCallLog = firstLine.replace(/Call log:[\s\S]*$/i, "").trim();
  const redactedQuotes = withoutCallLog.replace(/"[^"]{4,}"/g, '"[REDACTED]"');
  const prefix =
    stepContext?.action
      ? `Step ${stepContext.index ?? 0} (${stepContext.action}${stepContext.selector ? ` ${stepContext.selector}` : ""}) failed: `
      : "";
  return `${prefix}${redactedQuotes}`.slice(0, 260);
}

interface ResolvedFrameGuard {
  frame: Frame;
  verifyOrigin: () => Promise<string>;
}

async function resolveAndBindTargetFrame(
  page: Page,
  targetFrame: BrowserTargetFrame,
  bpDomain: string,
  allowLocal: boolean,
  timeoutMs: number,
): Promise<ResolvedFrameGuard> {
  const candidate = targetFrame as unknown as {
    page?: () => Page;
    url?: () => string;
    isDetached?: () => boolean;
    owner?: () => { elementHandle?: (o?: { timeout?: number }) => Promise<import("playwright").ElementHandle | null> };
  };

  let resolvedFrame: Frame | null = null;
  if (typeof candidate.page === "function" && typeof candidate.url === "function") {
    if (candidate.page() !== page) {
      throw new Error(
        "INVALID_TARGET_FRAME: Provided Frame does not belong to the accelerated host page.",
      );
    }
    if (typeof candidate.isDetached === "function" && candidate.isDetached()) {
      throw new Error("INVALID_TARGET_FRAME: Provided Frame is detached.");
    }
    resolvedFrame = targetFrame as unknown as Frame;
  } else if (typeof candidate.owner === "function") {
    const ownerLoc = candidate.owner();
    if (!ownerLoc || typeof ownerLoc.elementHandle !== "function") {
      throw new Error("INVALID_TARGET_FRAME: Unable to inspect FrameLocator owner element.");
    }
    const handle = await ownerLoc.elementHandle({ timeout: timeoutMs }).catch(() => null);
    if (!handle) {
      throw new Error("INVALID_TARGET_FRAME: Target iframe element not found in host page.");
    }
    try {
      const ownerFrame = await handle.ownerFrame();
      if (!ownerFrame || ownerFrame.page() !== page) {
        throw new Error(
          "INVALID_TARGET_FRAME: Target iframe does not belong to the accelerated host page.",
        );
      }
      resolvedFrame = await handle.contentFrame();
    } finally {
      await handle.dispose().catch(() => {});
    }
  } else {
    throw new Error(
      "INVALID_TARGET_FRAME: targetFrame must be a Playwright Frame or FrameLocator owned by the host page.",
    );
  }

  if (!resolvedFrame || (typeof resolvedFrame.isDetached === "function" && resolvedFrame.isDetached())) {
    throw new Error("INVALID_TARGET_FRAME: Target iframe has no attached document.");
  }

  const verifyOrigin = async (): Promise<string> => {
    if (typeof resolvedFrame!.isDetached === "function" && resolvedFrame!.isDetached()) {
      throw new Error("INVALID_TARGET_FRAME: Target iframe detached during execution.");
    }
    const frameUrl = resolvedFrame!.url();
    if (!frameUrl || frameUrl === "about:blank") {
      throw new Error("INVALID_TARGET_FRAME: Target iframe has not loaded an allowed document URL.");
    }
    const parsed = await validateGotoUrlForBlueprint(frameUrl, bpDomain, allowLocal);
    return parsed.origin;
  };

  await verifyOrigin();
  return { frame: resolvedFrame, verifyOrigin };
}

async function inspectResolvedDomControl(
  target: BrowserTargetFrame,
  selector: string,
  opts: { checkSubmitRisk?: boolean; timeoutMs: number },
): Promise<void> {
  const loc = target.locator(selector);
  const first = typeof loc?.first === "function" ? loc.first() : loc;
  if (!first || typeof first.evaluate !== "function") return;

  const meta = await first
    .evaluate((el: Element) => {
      const htmlEl = el as HTMLElement;
      const tag = htmlEl.tagName.toLowerCase();
      const inputType = (htmlEl.getAttribute("type") || "").trim().toLowerCase();
      const id = htmlEl.getAttribute("id") || "";
      let labelText = "";
      if (id) {
        const lbl = htmlEl.ownerDocument?.querySelector(`label[for="${CSS.escape(id)}"]`);
        if (lbl) labelText = (lbl.textContent || "").trim();
      }
      const parentLabel = htmlEl.closest("label");
      if (!labelText && parentLabel) {
        labelText = (parentLabel.textContent || "").trim();
      }
      const formEl = htmlEl.closest("form");
      const isSubmitControl =
        (tag === "input" && (inputType === "submit" || inputType === "image")) ||
        (tag === "button" &&
          (inputType === "submit" ||
            (inputType === "" && Boolean(formEl || htmlEl.hasAttribute("form")))));
      return {
        tag,
        inputType,
        autocomplete: htmlEl.getAttribute("autocomplete") || "",
        name: htmlEl.getAttribute("name") || "",
        id,
        placeholder: htmlEl.getAttribute("placeholder") || "",
        ariaLabel: htmlEl.getAttribute("aria-label") || "",
        labelText: labelText.slice(0, 120),
        text: (htmlEl.textContent || "").trim().slice(0, 120),
        isSubmitControl,
      };
    }, undefined, { timeout: Math.min(opts.timeoutMs, 3000) })
    .catch(() => null);

  if (!meta) return;
  const combinedMeta = [
    meta.autocomplete,
    meta.name,
    meta.id,
    meta.placeholder,
    meta.ariaLabel,
    meta.labelText,
    meta.tag === "button" || meta.inputType === "submit" || meta.inputType === "button"
      ? meta.text
      : "",
  ].join(" ");
  if (LIVE_DOM_PAYMENT_CONTROL_RE.test(combinedMeta)) {
    throw new Error(
      `ZERO_PCI_BLOCKED: Live DOM control matched payment/checkout metadata ("${selector}"). Hand off to a human for payment entry.`,
    );
  }
  if (opts.checkSubmitRisk && meta.isSubmitControl) {
    throw new Error(
      `DRAFT_SUBMIT_BLOCKED: Refused to activate submit-capable control "${selector}" while autoSubmit is false.`,
    );
  }
}

async function installReversibleInTabNetworkGuard(
  page: Page,
  bpDomain: string,
  allowLocal: boolean,
  onBlock: (reason: string) => void,
): Promise<{ dispose: () => Promise<void> }> {
  let disposed = false;
  let cdp: CDPSession | null = null;
  let routeHandler: ((route: import("playwright").Route) => Promise<void>) | null = null;

  // Prefer CDP Fetch domain (intercepts EVERY redirect hop inside Chrome without modifying window.open)
  try {
    const ctx = typeof page.context === "function" ? page.context() : null;
    if (ctx && typeof ctx.newCDPSession === "function") {
      cdp = await ctx.newCDPSession(page);
      await cdp.send("Fetch.enable", {
        patterns: [{ urlPattern: "*", requestStage: "Request" }],
      });
      cdp.on("Fetch.requestPaused", async (ev) => {
        if (disposed) {
          await cdp?.send("Fetch.continueRequest", { requestId: ev.requestId }).catch(() => {});
          return;
        }
        const reqUrl = ev.request?.url ?? "";
        if (!reqUrl || !/^https?:\/\//i.test(reqUrl)) {
          await cdp?.send("Fetch.continueRequest", { requestId: ev.requestId }).catch(() => {});
          return;
        }
        try {
          if (ev.resourceType === "Document") {
            await validateGotoUrlForBlueprint(reqUrl, bpDomain, allowLocal);
          } else {
            await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
          }
          await cdp?.send("Fetch.continueRequest", { requestId: ev.requestId }).catch(() => {});
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (ev.resourceType === "Document") {
            onBlock(msg);
          }
          await cdp
            ?.send("Fetch.failRequest", {
              requestId: ev.requestId,
              errorReason: "BlockedByClient",
            })
            .catch(() => {});
        }
      });
      return {
        dispose: async () => {
          disposed = true;
          if (cdp) {
            const session = cdp;
            cdp = null;
            await session.send("Fetch.disable").catch(() => {});
            await session.detach().catch(() => {});
          }
        },
      };
    }
  } catch {
    if (cdp) {
      await cdp.detach().catch(() => {});
      cdp = null;
    }
  }

  // Fallback for environments without CDP session support (e.g. mocked pages in unit tests)
  if (typeof page.route === "function") {
    routeHandler = async (route) => {
      if (disposed) {
        await route.continue().catch(() => {});
        return;
      }
      const req = route.request();
      const reqUrl = req.url();
      if (!reqUrl || !/^https?:\/\//i.test(reqUrl)) {
        await route.continue().catch(() => {});
        return;
      }
      try {
        if (req.isNavigationRequest()) {
          await validateGotoUrlForBlueprint(reqUrl, bpDomain, allowLocal);
        } else {
          await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
        }
        await route.continue().catch(() => {});
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (req.isNavigationRequest()) {
          onBlock(msg);
        }
        await route.abort("blockedbyclient").catch(() => {});
      }
    };
    await page.route("**/*", routeHandler).catch(() => {
      routeHandler = null;
    });
  }

  return {
    dispose: async () => {
      disposed = true;
      if (routeHandler && typeof page.unroute === "function") {
        const h = routeHandler;
        routeHandler = null;
        await page.unroute("**/*", h).catch(() => {});
      }
    },
  };
}

/**
 * Executes a pre-validated `PreparedInTabBrowserPlan` live inside an existing single Playwright `page`
 * (or verified embedded `targetFrame`) with request-time SSRF/redirect protection, live DOM payment
 * control checks, TOCTOU-free buffer attachments, ZERO new tabs, and ZERO LLM tokens.
 */
export async function executeInTabBrowserPlan(
  page: Page,
  plan: PreparedInTabBrowserPlan,
  opts: {
    targetFrame?: BrowserTargetFrame;
    limit?: number;
    timeoutMs?: number;
    debug?: boolean;
    /** Invoked synchronously right before a potentially mutating/submit transmission hits the wire. */
    onBeforeTransmit?: () => void;
  } = {},
): Promise<RunResult> {
  const start = performance.now();
  const diagnostics: string[] = [];
  const stepTimeoutMs = Math.max(1000, Math.min(opts.timeoutMs ?? 15_000, 60_000));
  const overallDeadline = Date.now() + Math.max(stepTimeoutMs * 2, 30_000);
  const { blueprint: bp, tier2, autoSubmit, submitStepIndex, skipSet } = plan;

  const remainingMs = (): number => {
    const left = overallDeadline - Date.now();
    if (left <= 0) {
      throw new Error("DOM_TIMEOUT: Overall browser execution deadline exceeded.");
    }
    return Math.min(stepTimeoutMs, left);
  };

  let stepsExecuted = 0;
  let filesAttached = 0;
  let submitted = false;
  let remoteRequestSent = false;
  let writeDispatched = false;
  let transmittedNotified = false;
  let navBlockReason: string | null = null;
  let activeStepCtx: { index?: number; action?: string; selector?: string } | undefined;

  const notifyTransmit = () => {
    if (!transmittedNotified) {
      transmittedNotified = true;
      opts.onBeforeTransmit?.();
    }
  };

  // Track every popup closure promise and await them all in finally
  const popupClosePromises: Promise<void>[] = [];
  const onPopup = (popup: Page) => {
    diagnostics.push("closed unexpected popup to preserve single-tab invariant");
    popupClosePromises.push(popup.close().catch(() => {}));
  };
  if (typeof page.on === "function") {
    page.on("popup", onPopup);
  }

  // Track committed main-frame document metadata separately from uncommitted navigation responses
  // (`inTabPendingNav`) so an outstanding response for `/next` never pairs with `/form` HTML.
  const normalizeInTabNavUrl = (rawUrl: string): string => {
    if (!rawUrl) return "";
    try {
      const u = new URL(rawUrl);
      u.hash = "";
      return u.toString();
    } catch {
      return rawUrl.split("#")[0] ?? rawUrl;
    }
  };
  type InTabPendingNavMeta = {
    url: string;
    status: number;
    contentType: string;
    res: import("playwright").Response;
    differsFromCommittedUrl: boolean;
  };
  const inTabNavState: {
    lastStatus: number;
    navSeq: number;
    lastContentType: string;
    pendingNav: InTabPendingNavMeta | null;
  } = {
    lastStatus: 200,
    navSeq: 0,
    lastContentType: "text/html",
    pendingNav: null,
  };
  const readInTabPendingNav = (): InTabPendingNavMeta | null => inTabNavState.pendingNav;
  let postSubmitMutationFailure: string | null = null;
  const pendingSubmitRequests = new Set<import("playwright").Request>();
  let notifySubmitIdle: (() => void) | null = null;
  const checkSubmitIdle = () => {
    if (pendingSubmitRequests.size === 0 && notifySubmitIdle) {
      const fn = notifySubmitIdle;
      notifySubmitIdle = null;
      fn();
    }
  };
  const onInTabRequest = (req: import("playwright").Request) => {
    try {
      if (!writeDispatched || !plan.isEffectiveWrite) return;
      const isNav = typeof req.isNavigationRequest === "function" ? req.isNavigationRequest() : false;
      if (isNav) return;
      const reqMethod = typeof req.method === "function" ? req.method().toUpperCase() : "GET";
      if (reqMethod === "POST" || reqMethod === "PUT" || reqMethod === "PATCH" || reqMethod === "DELETE") {
        pendingSubmitRequests.add(req);
      }
    } catch {
      // ignore detached request errors
    }
  };
  const onInTabNavResponse = (res: import("playwright").Response) => {
    try {
      const req = typeof res.request === "function" ? res.request() : null;
      const isNav = req && typeof req.isNavigationRequest === "function" ? req.isNavigationRequest() : false;
      const mainFrame = typeof page.mainFrame === "function" ? page.mainFrame() : null;
      const resFrame = typeof res.frame === "function" ? res.frame() : null;
      // Correlate post-submit asynchronous fetch/XHR mutation responses (e.g. delayed HTTP 422 on submit)
      // and reconcile in-flight pending submit requests so a failing async write NEVER confirms via a stale banner.
      if (!isNav && writeDispatched && plan.isEffectiveWrite && req) {
        const reqMethod = typeof req.method === "function" ? req.method().toUpperCase() : "GET";
        if (reqMethod === "POST" || reqMethod === "PUT" || reqMethod === "PATCH" || reqMethod === "DELETE") {
          const st = res.status();
          if (st >= 400 && !postSubmitMutationFailure) {
            postSubmitMutationFailure = `Asynchronous submit ${reqMethod} returned HTTP ${st}`;
          }
        }
      }
      if (req && pendingSubmitRequests.delete(req)) {
        checkSubmitIdle();
      }
      if (isNav && (!mainFrame || !resFrame || resFrame === mainFrame)) {
        const st = res.status();
        if (st < 300 || st >= 400) {
          inTabNavState.navSeq++;
          const hdrs = typeof res.headers === "function" ? res.headers() : {};
          const ct = hdrs["content-type"] ?? hdrs["Content-Type"] ?? "text/html";
          const resUrl =
            typeof res.url === "function"
              ? res.url()
              : typeof req?.url === "function"
                ? req.url()
                : "";
          const normResUrl = normalizeInTabNavUrl(resUrl);
          const normCurUrl = normalizeInTabNavUrl(page.url());
          if (normResUrl) {
            inTabNavState.pendingNav = {
              url: normResUrl,
              status: st,
              contentType: ct,
              res,
              differsFromCommittedUrl: normResUrl !== normCurUrl,
            };
          } else {
            inTabNavState.lastStatus = st;
            inTabNavState.lastContentType = ct;
            inTabNavState.pendingNav = null;
          }
        }
      }
    } catch {
      // ignore detached frame/request errors
    }
  };
  const onInTabFrameNavigated = (frame: Frame) => {
    try {
      const mainFrame = typeof page.mainFrame === "function" ? page.mainFrame() : null;
      if (!mainFrame || frame === mainFrame) {
        inTabNavState.navSeq++;
        const normFrameUrl = normalizeInTabNavUrl(
          typeof frame.url === "function" ? frame.url() : page.url(),
        );
        if (inTabNavState.pendingNav && normFrameUrl === inTabNavState.pendingNav.url) {
          inTabNavState.lastStatus = inTabNavState.pendingNav.status;
          inTabNavState.lastContentType = inTabNavState.pendingNav.contentType;
          inTabNavState.pendingNav = null;
        }
      }
    } catch {
      // ignore detached frame errors
    }
  };
  const onInTabRequestFailed = (req: import("playwright").Request) => {
    try {
      if (writeDispatched && plan.isEffectiveWrite) {
        const reqMethod = typeof req.method === "function" ? req.method().toUpperCase() : "GET";
        if (reqMethod === "POST" || reqMethod === "PUT" || reqMethod === "PATCH" || reqMethod === "DELETE") {
          if (!postSubmitMutationFailure) {
            postSubmitMutationFailure = `Asynchronous submit ${reqMethod} failed on network`;
          }
        }
      }
      if (pendingSubmitRequests.delete(req)) {
        checkSubmitIdle();
      }
    } catch {
      // ignore
    }
  };
  if (typeof page.on === "function") {
    page.on("request", onInTabRequest);
    page.on("response", onInTabNavResponse);
    page.on("framenavigated", onInTabFrameNavigated);
    page.on("requestfailed", onInTabRequestFailed);
  }

  let frameGuard: ResolvedFrameGuard | null = null;
  let networkGuard: { dispose: () => Promise<void> } | null = null;
  const target: BrowserTargetFrame = opts.targetFrame ?? page;

  try {
    // 1) Bind & verify targetFrame ownership + origin BEFORE any DOM interaction
    if (plan.isCustomFrame && opts.targetFrame) {
      frameGuard = await resolveAndBindTargetFrame(
        page,
        opts.targetFrame,
        bp.domain,
        plan.allowLocal,
        remainingMs(),
      );
    }

    // 2) Install reversible request-time network guard BEFORE navigation (blocks unsafe 3xx redirects!)
    networkGuard = await installReversibleInTabNetworkGuard(
      page,
      bp.domain,
      plan.allowLocal,
      (reason) => {
        if (!navBlockReason) navBlockReason = reason;
      },
    );

    const runSingleStep = async (step: DomStep, stepIndex: number): Promise<void> => {
      const budget = remainingMs();
      activeStepCtx = {
        index: stepIndex,
        action: step.action,
        selector: "selector" in step ? step.selector : undefined,
      };
      switch (step.action) {
        case "goto": {
          if (plan.isCustomFrame) {
            diagnostics.push("skipped goto step because targetFrame was provided");
            return;
          }
          const renderedUrl = plan.renderedGotoUrls.get(stepIndex);
          if (!renderedUrl) {
            throw new Error("UNSAFE_GOTO_URL: Missing validated goto URL.");
          }
          remoteRequestSent = true;
          const beforeGotoSeq = inTabNavState.navSeq;
          const gotoRes = await page.goto(renderedUrl, {
            waitUntil: step.waitUntil,
            timeout: budget,
          });
          if (gotoRes) {
            // Commit `inTabPendingNav` STRICTLY by response identity (`pendingNav.res === gotoRes`) so an
            // older overlapping `goto` can NEVER commit a newer same-URL response.
            if (inTabNavState.pendingNav && inTabNavState.pendingNav.res === gotoRes) {
              inTabNavState.lastStatus = inTabNavState.pendingNav.status;
              inTabNavState.lastContentType = inTabNavState.pendingNav.contentType;
              inTabNavState.pendingNav = null;
            } else if (inTabNavState.navSeq === beforeGotoSeq && !inTabNavState.pendingNav) {
              inTabNavState.lastStatus = gotoRes.status();
              const gotoHdrs = typeof gotoRes.headers === "function" ? gotoRes.headers() : {};
              const gotoCt = gotoHdrs["content-type"] ?? gotoHdrs["Content-Type"];
              if (gotoCt) inTabNavState.lastContentType = gotoCt;
            }
          }
          if (navBlockReason) {
            throw new Error(navBlockReason);
          }
          const landedUrl = page.url();
          if (landedUrl && landedUrl !== "about:blank") {
            await validateGotoUrlForBlueprint(landedUrl, bp.domain, plan.allowLocal);
          }
          stepsExecuted++;
          break;
        }
        case "waitForSelector": {
          await target
            .locator(step.selector)
            .first()
            .waitFor({ state: "attached", timeout: Math.min(step.timeoutMs, budget) })
            .catch(() => {});
          stepsExecuted++;
          break;
        }
        case "fill": {
          if (skipSet.has(step.selector.trim())) {
            diagnostics.push(`skipped fill ${step.selector}`);
            return;
          }
          if (frameGuard) await frameGuard.verifyOrigin();
          await inspectResolvedDomControl(target, step.selector, { timeoutMs: budget });
          const val = plan.renderedStepValues.get(stepIndex) ?? "";
          await target.locator(step.selector).fill(val, { timeout: budget });
          stepsExecuted++;
          break;
        }
        case "select": {
          if (skipSet.has(step.selector.trim())) {
            diagnostics.push(`skipped select ${step.selector}`);
            return;
          }
          if (frameGuard) await frameGuard.verifyOrigin();
          await inspectResolvedDomControl(target, step.selector, { timeoutMs: budget });
          const val = plan.renderedStepValues.get(stepIndex) ?? "";
          await target.locator(step.selector).selectOption(val, { timeout: budget });
          stepsExecuted++;
          break;
        }
        case "click": {
          if (frameGuard) await frameGuard.verifyOrigin();
          await inspectResolvedDomControl(target, step.selector, {
            checkSubmitRisk: !autoSubmit,
            timeoutMs: budget,
          });
          if (autoSubmit) {
            notifyTransmit();
            remoteRequestSent = true;
            writeDispatched = true;
          }
          await target.locator(step.selector).click({ timeout: budget });
          stepsExecuted++;
          break;
        }
        case "press": {
          if (frameGuard) await frameGuard.verifyOrigin();
          await inspectResolvedDomControl(target, step.selector, {
            checkSubmitRisk: !autoSubmit,
            timeoutMs: budget,
          });
          if (autoSubmit) {
            notifyTransmit();
            remoteRequestSent = true;
            writeDispatched = true;
          }
          await target.locator(step.selector).press(step.key, { timeout: budget });
          stepsExecuted++;
          break;
        }
        case "waitMs": {
          await page.waitForTimeout(Math.min(step.ms, budget));
          stepsExecuted++;
          break;
        }
      }
    };

    // 3) Execute all pre-submit steps
    for (let i = 0; i < plan.stepsBeforeSubmit.length; i++) {
      await runSingleStep(plan.stepsBeforeSubmit[i]!, i);
    }

    // 4) Attach validated in-memory buffers via Playwright setInputFiles BEFORE submit
    for (const att of plan.validatedAttachments) {
      const budget = remainingMs();
      activeStepCtx = { action: "setInputFiles", selector: att.selector };
      if (frameGuard) await frameGuard.verifyOrigin();
      await inspectResolvedDomControl(target, att.selector, { timeoutMs: budget });
      await target.locator(att.selector).setInputFiles(
        {
          name: att.fileName,
          mimeType: att.mimeType,
          buffer: att.buffer,
        },
        { timeout: budget },
      );
      filesAttached++;
    }

    // 5) Either execute submit + post-submit steps (autoSubmit: true), or stop and focus (autoSubmit: false)
    if (autoSubmit && submitStepIndex >= 0) {
      if (frameGuard) await frameGuard.verifyOrigin();
      const hasSubsequentWait = plan.stepsFromSubmit
        .slice(1)
        .some((s) => s.action === "waitForSelector" || s.action === "waitMs");
      const submitStep = plan.stepsFromSubmit[0]!;
      const navBudget = Math.min(remainingMs(), 2500);
      const navPromise =
        !hasSubsequentWait && typeof page.waitForEvent === "function"
          ? page.waitForEvent("load", { timeout: navBudget }).catch(() => null)
          : null;
      notifyTransmit();
      remoteRequestSent = true;
      writeDispatched = true;
      await runSingleStep(submitStep, submitStepIndex);
      if (navPromise) {
        await Promise.race([
          navPromise,
          page
            .waitForLoadState("networkidle", { timeout: Math.min(remainingMs(), 2000) })
            .catch(() => null),
        ]);
      }
      for (let j = 1; j < plan.stepsFromSubmit.length; j++) {
        await runSingleStep(plan.stepsFromSubmit[j]!, submitStepIndex + j);
      }
      // Yield one microtask and await settlement of any in-flight asynchronous mutating request
      // (bounded by remaining budget, max 3000ms) BEFORE reading DOM or removing listeners.
      if (writeDispatched && plan.isEffectiveWrite) {
        await Promise.resolve();
        if (pendingSubmitRequests.size > 0) {
          const settleBudgetMs = Math.min(remainingMs(), 3000);
          await new Promise<void>((resolve) => {
            if (pendingSubmitRequests.size === 0) {
              resolve();
              return;
            }
            let settled = false;
            const done = () => {
              if (settled) return;
              settled = true;
              clearTimeout(timer);
              if (notifySubmitIdle === done) notifySubmitIdle = null;
              resolve();
            };
            const timer = setTimeout(done, settleBudgetMs);
            if (typeof timer.unref === "function") timer.unref();
            notifySubmitIdle = done;
          });
        }
      }
    } else if (!autoSubmit && plan.focusSelector) {
      const budget = remainingMs();
      activeStepCtx = { action: "focus", selector: plan.focusSelector };
      if (frameGuard) await frameGuard.verifyOrigin();
      await inspectResolvedDomControl(target, plan.focusSelector, { timeoutMs: budget });
      const focusLoc = target.locator(plan.focusSelector);
      if (typeof focusLoc.scrollIntoViewIfNeeded === "function") {
        await focusLoc.scrollIntoViewIfNeeded({ timeout: budget }).catch(() => {});
      }
      // Strictly call .focus() - NEVER .click() - so draft mode can NEVER accidentally submit a form
      if (typeof focusLoc.focus === "function") {
        await focusLoc.focus({ timeout: budget });
      }
    }

    // 6) Inspect final document status/classification, extract items, and verify confirmation
    // contract + negative write acknowledgements when submitted or on read-only recipes.
    let items: ExtractedItem[] = [];
    const shouldVerifyFinalDocument = autoSubmit || submitStepIndex < 0;
    const hasFieldsToExtract = Boolean(tier2.itemSelector) && Object.keys(tier2.fields ?? {}).length > 0;
    const mustVerifyWriteContract = Boolean(
      writeDispatched && plan.isEffectiveWrite && bp.outputContract && bp.outputContract.minItems > 0,
    );
    const shouldExtract = shouldVerifyFinalDocument && (hasFieldsToExtract || mustVerifyWriteContract);
    if (shouldVerifyFinalDocument) {
      let finalHtml = "";
      let finalDocUrl = `https://${bp.domain}`;
      let finalStatus = inTabNavState.lastStatus;
      let finalContentType = inTabNavState.lastContentType;
      let inTabSnapshotStable = false;
      for (let snapAttempt = 0; snapAttempt < 4; snapAttempt++) {
        const inTabPendingBefore = readInTabPendingNav();
        if (!frameGuard && inTabPendingBefore) {
          const curNorm = normalizeInTabNavUrl(page.url());
          // Same-URL reloads MUST wait for `framenavigated` or `goto` commitment
          if (inTabPendingBefore.differsFromCommittedUrl && curNorm === inTabPendingBefore.url) {
            inTabNavState.lastStatus = inTabPendingBefore.status;
            inTabNavState.lastContentType = inTabPendingBefore.contentType;
            inTabNavState.pendingNav = null;
          } else {
            if (snapAttempt < 3) {
              if (typeof page.waitForLoadState === "function") {
                await page.waitForLoadState("domcontentloaded", { timeout: 1000 }).catch(() => {});
              }
              continue;
            }
            break;
          }
        }
        const seqBefore = inTabNavState.navSeq;
        const statusBefore = inTabNavState.lastStatus;
        const ctBefore = inTabNavState.lastContentType;
        const urlBefore = frameGuard ? frameGuard.frame.url() : page.url();
        try {
          finalHtml = frameGuard
            ? await frameGuard.frame.content()
            : plan.isCustomFrame
              ? await target.locator(":root").evaluate((el: Element) => el.outerHTML)
              : await page.content();
          finalDocUrl = frameGuard ? frameGuard.frame.url() : page.url();
        } catch (err) {
          if (snapAttempt < 3) {
            if (typeof page.waitForLoadState === "function") {
              await page.waitForLoadState("domcontentloaded", { timeout: 2500 }).catch(() => {});
            }
            continue;
          }
          const errMsg = err instanceof Error ? err.message : String(err);
          if (/navigating|execution context was destroyed/i.test(errMsg)) {
            break;
          }
          throw err;
        }
        const inTabPendingAfterRead = readInTabPendingNav();
        if (
          !frameGuard &&
          inTabPendingAfterRead &&
          inTabPendingAfterRead.differsFromCommittedUrl &&
          normalizeInTabNavUrl(finalDocUrl) === inTabPendingAfterRead.url
        ) {
          inTabNavState.lastStatus = inTabPendingAfterRead.status;
          inTabNavState.lastContentType = inTabPendingAfterRead.contentType;
          inTabNavState.pendingNav = null;
          continue;
        }
        if (inTabNavState.navSeq === seqBefore && finalDocUrl === urlBefore && (frameGuard || !readInTabPendingNav())) {
          finalStatus = statusBefore;
          finalContentType = ctBefore;
          inTabSnapshotStable = true;
          break;
        }
        if (!frameGuard && readInTabPendingNav() && snapAttempt < 3 && typeof page.waitForLoadState === "function") {
          await page.waitForLoadState("domcontentloaded", { timeout: 1000 }).catch(() => {});
        }
        finalStatus = inTabNavState.lastStatus;
        finalContentType = inTabNavState.lastContentType;
      }
      if (!inTabSnapshotStable) {
        if (writeDispatched && plan.isEffectiveWrite) {
          return {
            ok: false,
            blueprintId: bp.id,
            version: bp.version,
            actionKind: bp.actionKind,
            mode: "browser",
            healed: false,
            latencyMs: Math.round(performance.now() - start),
            llmTokensUsed: 0,
            estimatedCostUsd: 0,
            items: [],
            stepsExecuted,
            filesAttached,
            submitted: false,
            remoteRequestSent: true,
            errorCode: "WRITE_OUTCOME_UNCERTAIN",
            error:
              "Submit was dispatched, but page kept navigating during post-submit DOM verification. Do not blindly retry.",
            ...(opts.debug ? { diagnostics } : {}),
          };
        }
        return {
          ok: false,
          blueprintId: bp.id,
          version: bp.version,
          actionKind: bp.actionKind,
          mode: "browser",
          healed: false,
          latencyMs: Math.round(performance.now() - start),
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items: [],
          stepsExecuted,
          filesAttached,
          submitted: false,
          remoteRequestSent,
          errorCode: "DOM_NAV_UNSTABLE",
          error:
            "Page kept navigating during final DOM snapshot acquisition; aborting to avoid inconsistent HTML/URL/status.",
          ...(opts.debug ? { diagnostics } : {}),
        };
      }

      const makeUncertainWriteResult = (error: string) => ({
        ok: false as const,
        blueprintId: bp.id,
        version: bp.version,
        actionKind: bp.actionKind,
        mode: "browser" as const,
        healed: false,
        latencyMs: Math.round(performance.now() - start),
        llmTokensUsed: 0,
        estimatedCostUsd: 0,
        items: [],
        stepsExecuted,
        filesAttached,
        submitted: false,
        remoteRequestSent: true,
        errorCode: "WRITE_OUTCOME_UNCERTAIN",
        error,
        ...(opts.debug ? { diagnostics } : {}),
      });

      // Compute unified read extraction limit from opts.limit + resolved/provided params,
      // clamped identically to Cold/Warm `MAX_EXTRACTION_LIMIT`.
      const isWriteVerify = Boolean(writeDispatched && plan.isEffectiveWrite);
      const rawReadLimit =
        opts.limit !== undefined
          ? opts.limit
          : !plan.isEffectiveWrite && bp.actionKind !== "write"
            ? typeof plan.resolvedParams.limit === "number"
              ? plan.resolvedParams.limit
              : plan.resolvedParams.limit !== undefined
                ? Number(plan.resolvedParams.limit)
                : plan.normalizedProvidedParams.limit !== undefined &&
                    plan.normalizedProvidedParams.limit !== ""
                  ? Number(plan.normalizedProvidedParams.limit)
                  : undefined
            : undefined;
      const effectiveReadLimit =
        rawReadLimit !== undefined && Number.isFinite(rawReadLimit) && rawReadLimit > 0
          ? Math.min(rawReadLimit, MAX_EXTRACTION_LIMIT)
          : undefined;
      const extractCap =
        isWriteVerify && bp.outputContract?.minItems
          ? effectiveReadLimit !== undefined
            ? Math.max(effectiveReadLimit, bp.outputContract.minItems)
            : MAX_EXTRACTION_LIMIT
          : effectiveReadLimit ?? MAX_EXTRACTION_LIMIT;
      if (shouldExtract && hasFieldsToExtract && finalHtml) {
        // Resolve relative URLs against the FULL document URL (preserving directory context)
        const effectiveDocUrl = (() => {
          try {
            const parsed = new URL(finalDocUrl);
            if (parsed.protocol === "http:" || parsed.protocol === "https:") {
              return parsed.toString();
            }
          } catch {
            // fall through
          }
          return `https://${bp.domain}`;
        })();
        items = extractFromHtml(
          finalHtml,
          tier2.itemSelector,
          tier2.fallbackItemSelectors,
          tier2.fields,
          effectiveDocUrl,
          extractCap,
          tier2.dedupeBy,
          { pageUrl: effectiveDocUrl },
        );
      }

      const docFailure = classifyHttpResponseFailure({
        status: finalStatus,
        finalUrl: finalDocUrl,
        body: finalHtml,
        contentType: finalContentType || "text/html",
        blockIndicators: bp.tier1_http?.blockIndicators ?? DEFAULT_BLOCK_INDICATORS,
        checkLoginAndGeo: true,
      });
      const httpStatusFailure = finalStatus >= 400 ? `HTTP ${finalStatus} error` : null;
      const negWriteAck =
        writeDispatched && plan.isEffectiveWrite
          ? detectNegativeWriteAck(items, finalHtml)
          : null;
      const unresolvedSubmitFailure =
        writeDispatched && plan.isEffectiveWrite && pendingSubmitRequests.size > 0
          ? "Asynchronous submit mutation request did not complete before verification timeout"
          : null;
      if (postSubmitMutationFailure || unresolvedSubmitFailure || docFailure || httpStatusFailure || negWriteAck) {
        const failureReason =
          postSubmitMutationFailure ??
          unresolvedSubmitFailure ??
          negWriteAck ??
          docFailure?.reason ??
          httpStatusFailure ??
          "Final document failed verification";
        if (writeDispatched && plan.isEffectiveWrite) {
          return makeUncertainWriteResult(
            `Submit was dispatched, but post-submit response failed verification (${failureReason}). Do not blindly retry.`,
          );
        }
        return {
          ok: false,
          blueprintId: bp.id,
          version: bp.version,
          actionKind: bp.actionKind,
          mode: "browser",
          healed: false,
          latencyMs: Math.round(performance.now() - start),
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items,
          stepsExecuted,
          filesAttached,
          submitted: false,
          remoteRequestSent,
          errorCode:
            docFailure?.kind === "auth_required"
              ? "AUTH_REQUIRED"
              : docFailure?.kind === "service_unavailable"
                ? "SERVICE_UNAVAILABLE"
                : docFailure
                  ? "BOT_BLOCKED"
                  : "EXTRACTION_FAILED",
          error: failureReason,
          ...(opts.debug ? { diagnostics } : {}),
        };
      }

      // Enforce full outputContract on dispatched writes (NEVER silently drop requiredFields).
      if (shouldExtract && bp.outputContract && bp.outputContract.minItems > 0) {
        const declaredFields = new Set(Object.keys(tier2.fields ?? {}));
        const effectiveContract = isWriteVerify
          ? bp.outputContract
          : {
              ...bp.outputContract,
              requiredFields: bp.outputContract.requiredFields.filter((f) => declaredFields.has(f)),
            };
        const check = verifyOutput(items, effectiveContract, effectiveReadLimit, {
          preserveContractMinItems: isWriteVerify,
        });
        if (!check.valid) {
          if (writeDispatched && plan.isEffectiveWrite) {
            // Consolidate uncertain write results so failed contract checks NEVER return stale/partial items
            return makeUncertainWriteResult(
              `Submit was dispatched, but post-submit confirmation did not satisfy outputContract (${check.reason ?? "missing confirmation"}). Do not blindly retry.`,
            );
          }
          if (autoSubmit || submitStepIndex < 0) {
            return {
              ok: false,
              blueprintId: bp.id,
              version: bp.version,
              actionKind: bp.actionKind,
              mode: "browser",
              healed: false,
              latencyMs: Math.round(performance.now() - start),
              llmTokensUsed: 0,
              estimatedCostUsd: 0,
              items,
              stepsExecuted,
              filesAttached,
              submitted: false,
              remoteRequestSent,
              errorCode: "EXTRACTION_FAILED",
              error: `Browser extraction failed outputContract (${check.reason ?? "insufficient items"}).`,
              ...(opts.debug ? { diagnostics } : {}),
            };
          }
        }
      }
      if (effectiveReadLimit !== undefined && items.length > effectiveReadLimit) {
        items = items.slice(0, effectiveReadLimit);
      }
    }

    if (opts.limit !== undefined && opts.limit > 0) {
      const clampedOptLimit = Math.min(opts.limit, MAX_EXTRACTION_LIMIT);
      if (items.length > clampedOptLimit) {
        items = items.slice(0, clampedOptLimit);
      }
    }
    submitted = autoSubmit && submitStepIndex >= 0 && writeDispatched;

    return {
      ok: true,
      blueprintId: bp.id,
      version: bp.version,
      actionKind: bp.actionKind,
      mode: "browser",
      healed: false,
      latencyMs: Math.round(performance.now() - start),
      llmTokensUsed: 0,
      estimatedCostUsd: 0,
      items,
      stepsExecuted,
      filesAttached,
      submitted,
      remoteRequestSent,
      ...(opts.debug ? { diagnostics } : {}),
    };
  } catch (err) {
    const rawMsg = navBlockReason ?? (err instanceof Error ? err.message : String(err));
    const safeMsg = sanitizeBrowserError(navBlockReason ? new Error(navBlockReason) : err, activeStepCtx);
    const errorCode =
      writeDispatched && plan.isEffectiveWrite
        ? "WRITE_OUTCOME_UNCERTAIN"
        : rawMsg.includes("LEDGER_PERSIST_FAILED")
          ? "LEDGER_PERSIST_FAILED"
          : rawMsg.includes("ZERO_PCI_BLOCKED")
            ? "ZERO_PCI_BLOCKED"
            : rawMsg.includes("UNSAFE_GOTO_URL")
              ? "UNSAFE_GOTO_URL"
              : rawMsg.includes("SSRF_BLOCKED")
                ? "SSRF_BLOCKED"
                : rawMsg.includes("INVALID_TARGET_FRAME")
                  ? "INVALID_TARGET_FRAME"
                  : rawMsg.includes("DRAFT_SUBMIT_BLOCKED")
                    ? "DRAFT_SUBMIT_BLOCKED"
                    : rawMsg.includes("DOM_TIMEOUT")
                      ? "DOM_TIMEOUT"
                      : "DOM_STEP_FAILED";
    return {
      ok: false,
      blueprintId: bp.id,
      version: bp.version,
      actionKind: bp.actionKind,
      mode: "browser",
      healed: false,
      latencyMs: Math.round(performance.now() - start),
      llmTokensUsed: 0,
      estimatedCostUsd: 0,
      items: [],
      stepsExecuted,
      filesAttached,
      submitted: false,
      remoteRequestSent,
      errorCode,
      error: safeMsg,
      ...(opts.debug ? { diagnostics } : {}),
    };
  } finally {
    if (typeof page.off === "function") {
      page.off("popup", onPopup);
      page.off("request", onInTabRequest);
      page.off("response", onInTabNavResponse);
      page.off("framenavigated", onInTabFrameNavigated);
      page.off("requestfailed", onInTabRequestFailed);
    }
    if (popupClosePromises.length > 0) {
      await Promise.allSettled(popupClosePromises);
    }
    if (networkGuard) {
      await networkGuard.dispose().catch(() => {});
    }
  }
}
