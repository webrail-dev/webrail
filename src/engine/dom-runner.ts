import { isWebrailItself } from "../config/own-command.js";
import crypto from "node:crypto";
import { isSameSiteHost } from "./public-suffix.js";
import { isPageAskedFor, mayBeSamePage, standsIn, toItem, visibleHtml } from "../compiler/action-path.js";
import { isWithoutRest, standsInPage } from "./rest-of-page.js";
import { bothSay, enteredFrom, StepQuestion, hasSent, hasSentAll, isKnownFact, judge, type Verdict } from "../compiler/judging.js";
import { findControl, noteTyped, pressControl, pressKey, type FoundControl } from "./named-control.js";
import { ChangeWatch, followSockets, PressWatch, WATCH_MS, type PressResult, type SentPage } from "./press-watch.js";
import { drawnHtml, trackPageActivity, type PageActivity } from "./page-settle.js";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { chromium, type Browser, type BrowserContext, type CDPSession, type ElementHandle, type Frame, type Locator, type Page } from "playwright";
import {
  DEFAULT_BLOCK_INDICATORS,
  isSafeCssSelector,
  type Blueprint,
  type DomStep,
  type InputParam,
  type OutputContract,
  type Tier2Dom,
} from "../schema/blueprint.js";
import { normalizeDomain } from "../registry/store.js";
import {
  assertSafePublicUrl,
  assertSafePublicUrlSync,
  isLocalhostAllowedByEnv,
} from "./net-guard.js";
import {
  captureCompactAxTree,
  connectToLocalCdp,
  describePausedRequest,
  describeRoutedRequest,
  DOM_MUTATION_BLOCKED,
  installPageSsrfGuards,
  isStateChangingBrowserGet,
  isStateChangingBrowserRequest,
  mutationBlockedReason,
  PRIVATE_REMOTE_ADDRESS_BLOCKED,
  privateRemoteAddressReason,
  resolveConfiguredCdpUrl,
  type CompactAxSnapshot,
  type OutgoingBrowserRequest,
  type PersistentProfileConnection,
} from "./cdp-fallback.js";
import { chromiumHere, makeRoomForBrowser, noBrowserStarted } from "./browser-start.js";
import { getEgressProxy, startEgressProxy } from "./egress-proxy.js";
import {
  assertNetworkAllowed,
  assertZeroPciDomStep,
  assertZeroPciParams,
  assertZeroPciRenderedRequest,
  isEffectiveWriteBlueprint,
  isOfflineMode,
  isStateChangingGetUrl,
  carriesWords,
  mayPressAChange,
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
import {
  clampMaxDownloadBytes,
  detectBinaryContent,
  isAttachmentContentDisposition,
  isContentTypeAllowed,
  normalizeMimeType,
  stageBinaryFileSafely,
  stagePlaywrightDownload,
  validateBinaryPayload,
  type BinaryDownloadOptions,
  type DownloadedFile,
  type PlaywrightDownloadLike,
  type StagedBinaryDownload,
} from "./binary-download.js";
import type { PinnedDeviceFingerprint, SessionManager } from "./session-manager.js";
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

/** Whether a browser stays off the screen. The tests of this program never put one there, whoever sits in front of it. */
export const isUnseen = (headless = true): boolean => headless || process.env.WEBRAIL_TEST_UNSEEN === "1";

export async function launchChromiumWithFallback(opts: {
  headless?: boolean;
  args?: string[];
  /** The browser people have on their computer first, for windows that they are to see. */
  prefer?: "chrome";
} = {}): Promise<Browser> {
  makeRoomForBrowser();
  const egress = await startEgressProxy();
  const launchOpts = {
    headless: isUnseen(opts.headless),
    args: [...(opts.args ?? []), ...(egress?.args ?? [])],
    ...(egress ? { proxy: egress.proxy } : {}),
  };
  const launch = async (channel?: "chrome" | "msedge", more: { timeout?: number; executablePath?: string } = {}): Promise<Browser> => {
    const browser = await chromium.launch({ ...launchOpts, ...(channel ? { channel } : {}), ...more });
    egress?.bindTo(browser);
    return browser;
  };
  if (opts.prefer) {
    // Now and then an installed Chrome stands still while it starts. There is another browser, so nobody waits three minutes for it.
    const installed = await launch(opts.prefer, { timeout: 15_000 }).catch(() => null);
    if (installed) return installed;
  }
  try {
    return await launch();
  } catch (firstErr) {
    const msg = firstErr instanceof Error ? firstErr.message : String(firstErr);
    if (!/executable doesn't exist|browserType\.launch/i.test(msg)) {
      egress?.close();
      throw firstErr;
    }
    const failures = [firstErr];
    const other = chromiumHere();
    if (other) {
      try {
        return await launch(undefined, { executablePath: other });
      } catch (err) {
        failures.push(err);
      }
    }
    for (const channel of ["chrome", "msedge"] as const) {
      try {
        return await launch(channel);
      } catch (err) {
        failures.push(err);
      }
    }
    egress?.close();
    throw noBrowserStarted(failures);
  }
}

/**
 * webrail itself ends this browser when it is through. A program that uses webrail as a library does not know of it, and an
 * open browser keeps a program from coming to its end.
 */
const IDLE_MS = 5_000;
let askedForAt = 0;
function endWhenIdle(b: Browser): void {
  const look = setInterval(() => {
    // It has ended by itself, and another one may be starting at this moment.
    if (!b.isConnected()) return void clearInterval(look);
    if (b.contexts().length > 0) askedForAt = Date.now();
    if (Date.now() - askedForAt < IDLE_MS) return;
    clearInterval(look);
    void closeSharedBrowser(b);
  }, 1000);
  look.unref();
}

export async function getSharedBrowser(): Promise<Browser> {
  askedForAt = Date.now();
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
      askedForAt = Date.now();
      if (!isWebrailItself()) endWhenIdle(b);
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
/**
 * Waits for the rows themselves. An empty row that is filled later is already there when the page is, and rows
 * further down often say "Loading..." until somebody scrolls to them.
 */
async function bringInRows(page: Page, itemSelector: string, looks: number): Promise<void> {
  if (typeof page.evaluate !== "function") return;
  let before = -1;
  for (let i = 0; i < looks; i++) {
    const seen = await page
      .evaluate((selector) => {
        const texts = Array.from(document.querySelectorAll(selector)).slice(0, 20).map((row) => ({ row, text: ((row as HTMLElement).innerText ?? "").trim() }));
        const waits = texts.find(({ text }) => /^(?:loading|please wait)\W*$/i.test(text));
        waits?.row.scrollIntoView({ block: "center" });
        return { filled: texts.filter(({ text }) => text.length >= 3).length, isWaiting: waits !== undefined };
      }, itemSelector)
      .catch(() => null);
    if (!seen || (!seen.isWaiting && (seen.filled >= 3 || (seen.filled > 0 && seen.filled === before && i >= 2)))) return;
    before = seen.filled;
    if (i + 1 < looks) await page.waitForTimeout(400);
  }
}

async function createIsolatedContext(
  opts: { allowImages?: boolean; fingerprint?: PinnedDeviceFingerprint } = {},
): Promise<BrowserContext> {
  const browser = await getSharedBrowser();
  const fp = opts.fingerprint;
  const ctx = await browser.newContext({
    userAgent: fp?.userAgent ?? CHROME_UA,
    viewport: fp?.viewport ?? { width: 1280, height: 800 },
    locale: fp?.locale ?? "en-US",
    ...(fp?.timezoneId ? { timezoneId: fp.timezoneId } : {}),
    acceptDownloads: true,
  });
  try {
    await ctx.route("**/*", (route) => {
      const type = route.request().resourceType();
      if (type === "font" || type === "media" || (!opts.allowImages && type === "image")) {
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
  downloads?: DownloadedFile[];
  /** Present when caller requested `stageDownloadsOnly: true`; caller commits after contract validation or aborts on failure. */
  stagedDownloads?: StagedBinaryDownload[];
  html: string;
  finalUrl: string;
  /** The list was on the page before the search and is empty after it. */
  nothingMatched?: boolean;
  httpStatus?: number;
  latencyMs: number;
  browserMode: "playwright" | "cdp" | "profile";
  axSnapshot?: CompactAxSnapshot;
  /** Session revision after optional post-execution cookie capture (for guarded markVerified). */
  sessionRevision?: number;
  /** What came of the last press of an action. */
  press?: PressResult;
  /** Whether the page is as it was when this had worked. */
  verdict?: Verdict;
  /** Steps whose button or field stands somewhere else now. */
  moved?: Array<{ index: number; selector: string }>;
  /** The page that it was done on, when that is another one than it was saved on, and the heading over it. */
  pressedOn?: { page: string; heading: string; beside: string };
}

export interface ExecuteTier2DomOptions {
  cdpUrl?: string;
  /** When true with `cdpUrl`, reuses the existing tab (`context.pages()[0]`) instead of calling `context.newPage()`. */
  reuseExistingPage?: boolean;
  /** Opt-in to reuse the local `~/.webrail/chrome-profile` created by `webrail login` (headless). */
  useProfile?: boolean;
  captureAxSnapshot?: boolean;
  /** Opens a window that the person sees, for a site that answers nothing else. */
  window?: boolean;
  /**
   * Must be explicitly true (after write-policy verification) before executing mutating DOM steps
   * (`click`, `fill`, `press`) inside a logged-in `--cdp` Chrome or `--profile` session.
   */
  allowMutatingStepsInCdp?: boolean;
  /** The action was saved from the person's own signed-in browser. See `ownVisit` of the page guard. */
  isOwnPage?: boolean;
  /** What an answer of this reading action has to have. While the rows have not got it, the list is still to come. */
  contract?: OutputContract;
  /** Explicit offline flag (defaults to WEBRAIL_OFFLINE env). Blocks all browser egress when true. */
  offline?: boolean;
  /** Explicit output file path or directory for Tier-2 download steps. */
  saveTo?: string;
  /** Output directory for Tier-2 download steps. */
  downloadDir?: string;
  /** Optional allowlist of root directories that download output paths must stay strictly within. */
  allowedDownloadRoots?: string[];
  /** Maximum permitted download size in bytes (default 25 MiB, capped at 100 MiB). */
  maxDownloadBytes?: number;
  /** Optional cancellation signal (aborted when outer runner deadline expires) checked before committing files. */
  signal?: AbortSignal;
  /** Optional absolute epoch ms deadline propagated from outer runner. */
  deadlineAt?: number;
  /** Another action shows afterwards whether it was done. */
  isReadBack?: boolean;
  /** When true, stages downloaded files in temp files and returns `stagedDownloads` for caller-controlled atomic commit. */
  stageDownloadsOnly?: boolean;
  /** Boxes that were answered for another action of this site, before anything was pressed there. */
  siteBoxes?: Array<{ is: string; press?: string; anyNumber?: boolean }>;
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
  /** Optional encrypted session manager for injecting pinned fingerprint + stored cookies and capturing rotated cookies. */
  sessionManager?: SessionManager;
  /** Target portal domain for SessionManager cookie injection/capture. */
  sessionDomain?: string;
  /** Optional SessionManager profile name (defaults to "default"). */
  sessionProfile?: string;
}

/** Block reasons after which nothing read from the page may be returned as a result. */
function isFatalPageBlock(reason: string): boolean {
  return (
    reason.startsWith(DOM_MUTATION_BLOCKED) || reason.startsWith(PRIVATE_REMOTE_ADDRESS_BLOCKED)
  );
}

type UrlPolicyCheck = (url: string, actionKind: "read" | "write") => void;

/**
 * Downloads are fetched outside the page, so its request guard never sees them. Checking here
 * covers the first URL and every redirect hop, because `policyCheck` runs on each.
 */
function readOnlyDownloadCheck(policyCheck: UrlPolicyCheck | undefined): UrlPolicyCheck {
  return (url, actionKind) => {
    if (isStateChangingBrowserGet(url)) throw new Error(mutationBlockedReason(url, "GET"));
    policyCheck?.(url, actionKind);
  };
}

/**
 * Shared mutation classifier across runner & DOM layers:
 * URL-only GET download steps do NOT mutate page DOM, while selector clicks/fills/selects/presses do.
 */
export function isMutatingDomStep(step: DomStep): boolean {
  if (
    step.action === "fill" ||
    step.action === "select" ||
    step.action === "click" ||
    step.action === "press"
  ) {
    return true;
  }
  if (step.action === "download") {
    return Boolean(step.selector);
  }
  return false;
}

export interface PlaywrightDownloadStepInput extends BinaryDownloadOptions {
  page: Page;
  target?: Page | BrowserTargetFrame;
  url?: string;
  selector?: string;
  expectedContentTypes?: string[];
  timeoutMs?: number;
  deadlineAt?: number;
  allowLocalhost?: boolean;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  actionKind?: "read" | "write";
  checkSubmitRisk?: boolean;
  onBeforeTransmit?: () => void;
}

const MAX_DOWNLOAD_REDIRECTS = 5;

// Serialize selector-triggered Webrail downloads per Playwright Page so concurrent calls
// never cross-capture each other's download events, while external caller listeners stay untouched.
const pageSelectorDownloadQueues = new WeakMap<Page, Promise<void>>();

async function withSerializedPageDownload<T>(page: Page, fn: () => Promise<T>): Promise<T> {
  const prev = pageSelectorDownloadQueues.get(page) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = prev.then(() => current);
  pageSelectorDownloadQueues.set(page, chained);
  await prev;
  try {
    return await fn();
  } finally {
    release();
    if (pageSelectorDownloadQueues.get(page) === chained) {
      pageSelectorDownloadQueues.delete(page);
    }
  }
}

function toDownloadItem(dl: DownloadedFile): ExtractedItem {
  return {
    title: dl.filename,
    url: dl.url,
    savedPath: dl.savedPath,
    filename: dl.filename,
    contentType: dl.contentType,
    bytes: dl.bytes,
    sha256: dl.sha256,
    source: dl.source,
  };
}

function normalizeUrlForCorrelation(rawUrl?: string): string {
  if (!rawUrl) return "";
  try {
    const u = new URL(rawUrl);
    u.hash = "";
    return u.toString();
  } catch {
    return rawUrl.split("#")[0] ?? rawUrl;
  }
}

async function validateBrowserDownloadUrl(
  rawUrl: string,
  allowLocalhost: boolean,
  policyCheck?: (url: string, actionKind: "read" | "write") => void,
  actionKind: "read" | "write" = "read",
): Promise<void> {
  if (!rawUrl) return;
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith("data:")) {
    return;
  }
  if (trimmed.startsWith("blob:")) {
    const inner = trimmed.slice(5);
    if (/^https?:\/\//i.test(inner)) {
      assertSafePublicUrlSync(inner, { allowLocalhost });
      policyCheck?.(inner, actionKind);
      await assertSafePublicUrl(inner, { allowLocalhost });
    }
    return;
  }
  assertZeroPciRenderedRequest(trimmed);
  assertSafePublicUrlSync(trimmed, { allowLocalhost });
  policyCheck?.(trimmed, actionKind);
  await assertSafePublicUrl(trimmed, { allowLocalhost });
}

function makeHtmlFailureClassifier(finalUrl: string, status: number, contentType: string) {
  return (htmlSample: string) =>
    classifyHttpResponseFailure({
      status,
      body: htmlSample,
      finalUrl,
      contentType,
      blockIndicators: DEFAULT_BLOCK_INDICATORS,
      checkLoginAndGeo: true,
    });
}

function computeRemainingDownloadBudget(timeoutMs: number, deadlineAt?: number): number {
  const clamped = Math.max(1, Math.min(timeoutMs, 60_000));
  if (deadlineAt === undefined) return clamped;
  const rem = deadlineAt - Date.now();
  if (rem <= 0) {
    throw new Error("DOWNLOAD_FAILED: Download deadline exceeded before completion.");
  }
  return Math.max(1, Math.min(clamped, rem));
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new Error("DOWNLOAD_FAILED: Download cancelled because execution timed out or was aborted.");
  }
}

async function stageDownloadFromPlaywrightPageCore(
  input: PlaywrightDownloadStepInput,
): Promise<StagedBinaryDownload> {
  throwIfAborted(input.signal);
  const maxBytes = clampMaxDownloadBytes(input.maxDownloadBytes);
  const baseTimeoutMs = Math.max(1, Math.min(input.timeoutMs ?? 15_000, 60_000));
  const allowLocalhost = input.allowLocalhost ?? isLocalhostAllowedByEnv();
  const actionKind = input.actionKind ?? "read";
  const dlOpts: BinaryDownloadOptions = {
    saveTo: input.saveTo,
    downloadDir: input.downloadDir,
    allowedDownloadRoots: input.allowedDownloadRoots,
    maxDownloadBytes: maxBytes,
    filenameHint: input.filenameHint,
    usedPaths: input.usedPaths,
    signal: input.signal,
  };

  if (input.url) {
    let currentUrl = input.url.trim();
    const apiReq =
      typeof input.page.context === "function" ? input.page.context()?.request : undefined;

    if (apiReq && typeof apiReq.get === "function") {
      for (let hop = 0; hop <= MAX_DOWNLOAD_REDIRECTS; hop++) {
        throwIfAborted(input.signal);
        const hopTimeout = computeRemainingDownloadBudget(baseTimeoutMs, input.deadlineAt);
        assertZeroPciRenderedRequest(currentUrl);
        assertSafePublicUrlSync(currentUrl, { allowLocalhost });
        input.policyCheck?.(currentUrl, actionKind);
        await assertSafePublicUrl(currentUrl, { allowLocalhost });
        throwIfAborted(input.signal);
        if (hop === 0) {
          input.onBeforeTransmit?.();
        }
        const apiRes = await apiReq.get(currentUrl, {
          timeout: hopTimeout,
          maxRedirects: 0,
        });
        throwIfAborted(input.signal);
        const status = apiRes.status();
        const hdrs = apiRes.headers();
        if (
          (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) &&
          hdrs.location
        ) {
          if (hop >= MAX_DOWNLOAD_REDIRECTS) {
            throw new Error(
              `DOWNLOAD_FAILED: Exceeded maximum redirect hops (${MAX_DOWNLOAD_REDIRECTS}).`,
            );
          }
          currentUrl = new URL(hdrs.location, currentUrl).toString();
          continue;
        }
        if (status === 204) {
          throw new Error("DOWNLOAD_FAILED: Binary download returned HTTP 204 No Content.");
        }
        const ct = hdrs["content-type"] ?? "";
        const cd = hdrs["content-disposition"];
        if (status >= 400) {
          const errSample = await apiRes
            .text()
            .then((t) => t.slice(0, 16_384))
            .catch(() => "");
          const failure = classifyHttpResponseFailure({
            status,
            body: errSample,
            finalUrl: currentUrl,
            contentType: ct,
            blockIndicators: DEFAULT_BLOCK_INDICATORS,
            checkLoginAndGeo: true,
          });
          if (failure?.kind === "auth_required") {
            throw new Error(`AUTH_REQUIRED: ${failure.reason}`);
          }
          if (failure?.kind === "bot_blocked" || failure?.kind === "geo_restricted") {
            throw new Error(`BOT_BLOCKED: ${failure.reason}`);
          }
          throw new Error(`DOWNLOAD_FAILED: HTTP ${status} while downloading ${currentUrl}.`);
        }
        const declaredLen = Number(hdrs["content-length"]);
        if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
          throw new Error(
            `DOWNLOAD_TOO_LARGE: Upstream Content-Length (${declaredLen} bytes) exceeds maxDownloadBytes (${maxBytes} bytes).`,
          );
        }
        const bodyBuf = await apiRes.body();
        throwIfAborted(input.signal);
        if (bodyBuf.byteLength > maxBytes) {
          throw new Error(
            `DOWNLOAD_TOO_LARGE: Downloaded file (${bodyBuf.byteLength} bytes) exceeds maxDownloadBytes (${maxBytes} bytes).`,
          );
        }
        const { effectiveContentType } = validateBinaryPayload(bodyBuf, {
          contentType: ct,
          contentDisposition: cd,
          expectedContentTypes: input.expectedContentTypes,
          url: currentUrl,
          status,
          classifyHtmlFailure: makeHtmlFailureClassifier(currentUrl, status, ct),
        });
        return stageBinaryFileSafely(
          bodyBuf,
          {
            url: currentUrl,
            contentType: effectiveContentType,
            contentDisposition: cd,
            source: "playwright_response",
          },
          dlOpts,
        );
      }
      throw new Error("DOWNLOAD_FAILED: Redirect loop while downloading binary file.");
    }

    // Fallback when page.context().request is unavailable (e.g. mocked page)
    await validateBrowserDownloadUrl(currentUrl, allowLocalhost, input.policyCheck, actionKind);
    const stepTimeout = computeRemainingDownloadBudget(baseTimeoutMs, input.deadlineAt);
    let onDl: ((dl: unknown) => void) | null = null;
    let onAbort: (() => void) | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const dlPromise = new Promise<PlaywrightDownloadLike>((resolve, reject) => {
      onDl = (dl: unknown) => resolve(dl as PlaywrightDownloadLike);
      if (typeof input.page.on === "function") {
        input.page.on("download", onDl);
      }
      timer = setTimeout(
        () => reject(new Error(`DOWNLOAD_FAILED: Timed out waiting for download from ${currentUrl}.`)),
        stepTimeout,
      );
      if (typeof timer.unref === "function") timer.unref();
      if (input.signal) {
        onAbort = () => reject(new Error("DOWNLOAD_FAILED: Download cancelled."));
        if (input.signal.aborted) onAbort();
        else input.signal.addEventListener("abort", onAbort, { once: true });
      }
    });
    // Prevent unhandledRejection if goto throws before dlPromise is awaited
    dlPromise.catch(() => {});
    try {
      input.onBeforeTransmit?.();
      const [dl] = await Promise.all([
        dlPromise,
        input.page.goto(currentUrl, { timeout: stepTimeout }).catch(() => null),
      ]);
      await validateBrowserDownloadUrl(
        typeof dl.url === "function" ? dl.url() : currentUrl,
        allowLocalhost,
        input.policyCheck,
        actionKind,
      );
      return await stagePlaywrightDownload(
        dl,
        {
          fallbackUrl: currentUrl,
          expectedContentTypes: input.expectedContentTypes,
          classifyHtmlFailure: makeHtmlFailureClassifier(currentUrl, 200, ""),
        },
        dlOpts,
      );
    } finally {
      if (timer) clearTimeout(timer);
      if (onAbort && input.signal) input.signal.removeEventListener("abort", onAbort);
      if (onDl && typeof input.page.off === "function") {
        try {
          input.page.off("download", onDl);
        } catch {
          // ignore
        }
      }
    }
  }

  if (!input.selector || !input.selector.trim()) {
    throw new Error("DOWNLOAD_FAILED: Download step requires either url or selector.");
  }
  const cleanSelector = input.selector.trim();
  if (!isSafeCssSelector(cleanSelector)) {
    throw new Error(`INVALID_SELECTOR: Unsafe download CSS selector "${cleanSelector}".`);
  }
  assertZeroPciDomStep({ action: "click", selector: cleanSelector });

  const target = input.target ?? input.page;
  const stepTimeout = computeRemainingDownloadBudget(baseTimeoutMs, input.deadlineAt);
  if (input.checkSubmitRisk && typeof target.locator === "function") {
    await inspectResolvedDomControl(target, cleanSelector, {
      checkSubmitRisk: true,
      timeoutMs: Math.min(stepTimeout, 8000),
    });
  }

  // Best-effort resolve clicked element's target href for accurate inline response correlation
  // so background images (e.g. logo.png) never hijack a clicked report.png link.
  let expectedHrefNorm = "";
  let targetFrameRef: Frame | null = null;
  if (typeof (target as unknown as { url?: () => string; page?: () => Page }).url === "function" && target !== input.page) {
    targetFrameRef = target as unknown as Frame;
  }
  if (typeof target.locator === "function") {
    try {
      const loc = target.locator(cleanSelector).first();
      if (typeof loc.evaluate === "function") {
        const rawHref = await loc
          .evaluate((el: Element) => {
            const anchor =
              el.tagName?.toLowerCase() === "a" ? el : el.closest?.("a");
            return anchor ? (anchor as HTMLAnchorElement).href || anchor.getAttribute("href") : null;
          })
          .catch(() => null);
        if (typeof rawHref === "string" && rawHref.trim()) {
          const baseHref =
            targetFrameRef?.url?.() ||
            (typeof input.page.url === "function" ? input.page.url() : "") ||
            "";
          try {
            expectedHrefNorm = normalizeUrlForCorrelation(
              baseHref ? new URL(rawHref.trim(), baseHref).toString() : rawHref.trim(),
            );
          } catch {
            expectedHrefNorm = normalizeUrlForCorrelation(rawHref.trim());
          }
        }
      }
    } catch {
      // ignore element inspection fallback on mocks/detached elements
    }
  }

  type DownloadRaceOutcome =
    | { kind: "download"; download: PlaywrightDownloadLike }
    | { kind: "response"; response: import("playwright").Response };

  let settled = false;
  let inlineGraceTimer: ReturnType<typeof setTimeout> | null = null;
  let authGraceTimer: ReturnType<typeof setTimeout> | null = null;
  let overallTimer: ReturnType<typeof setTimeout> | null = null;
  let onResponse: ((res: import("playwright").Response) => void) | null = null;
  let onDownload: ((dl: unknown) => void) | null = null;
  /** The page, and each window that the press has opened: a file can begin in there, also some time later. */
  const listened = new Set<Page>();
  const listen = (page: Page) => {
    if (settled || listened.has(page) || typeof page.on !== "function") return;
    listened.add(page);
    if (onDownload) page.on("download", onDownload);
    if (onResponse) page.on("response", onResponse);
    page.on("popup", listen);
  };
  let onAbort: (() => void) | null = null;
  let bestInlineCandidate: { response: import("playwright").Response; priority: number } | null = null;
  /** A link says itself which file it is about. One that only starts a script does not. */
  const linkNamesFile = /^https?:/.test(expectedHrefNorm) && expectedHrefNorm !== normalizeUrlForCorrelation((targetFrameRef ?? input.page).url?.() ?? "");
  /** The best file of another window so far, and why such a window showed none. */
  let beside: { outcome: DownloadRaceOutcome; rank: number } | null = null;
  let besideFailure: Error | null = null;
  const besideTimers: ReturnType<typeof setTimeout>[] = [];
  /** A press is over once the page itself has gone where it leads. */
  let endPress = () => {};
  const pressed = new Promise<void>((done) => (endPress = done));
  // Retain attachment response metadata (Content-Type + Content-Disposition) so native Playwright
  // downloads of magic-less formats (like text/csv) pass expectedContentTypes cleanly!
  const attachmentResponseMeta = new Map<string, { contentType: string; contentDisposition?: string }>();
  let lastAttachmentMeta: { contentType: string; contentDisposition?: string } | null = null;

  let resolveRace!: (v: DownloadRaceOutcome) => void;
  let rejectRace!: (e: Error) => void;
  const racePromise = new Promise<DownloadRaceOutcome>((resolve, reject) => {
    resolveRace = resolve;
    rejectRace = reject;
  });
  // Attach immediate rejection sink so an early timeout while click() is still pending NEVER
  // produces an unhandledRejection!
  racePromise.catch(() => {});

  const finishWith = (outcome: DownloadRaceOutcome) => {
    if (settled) return;
    settled = true;
    resolveRace(outcome);
  };
  const failWith = (err: Error) => {
    if (settled) return;
    settled = true;
    rejectRace(err);
  };

  /**
   * A press can open windows that have nothing to do with the file, and those can begin files too. When it is another
   * file than the link names, or one of another site where no link names any, the page itself comes first.
   */
  const offerBeside = (outcome: DownloadRaceOutcome, address: string) => {
    const hostOf = (at = "") => (URL.canParse(at) ? new URL(at.replace(/^blob:/, "")).hostname : "");
    const isAsked = linkNamesFile
      ? normalizeUrlForCorrelation(address) === expectedHrefNorm
      : isSameSiteHost(hostOf(address), hostOf(input.page.url?.()));
    const rank = (isAsked ? 2 : 0) + (outcome.kind === "download" ? 1 : 0);
    if (!beside || rank > beside.rank) beside = { outcome, rank };
    const takeAfter = (ms: number) => void (settled || besideTimers.push(setTimeout(() => finishWith(beside!.outcome), ms)));
    // The browser tells of a file as a page first, and a moment later that it keeps it.
    if (isAsked) takeAfter(outcome.kind === "download" ? 0 : 300);
    else void pressed.then(() => takeAfter(3000));
  };

  const cleanup = () => {
    for (const timer of besideTimers.splice(0)) clearTimeout(timer);
    if (inlineGraceTimer) {
      clearTimeout(inlineGraceTimer);
      inlineGraceTimer = null;
    }
    if (authGraceTimer) {
      clearTimeout(authGraceTimer);
      authGraceTimer = null;
    }
    if (overallTimer) {
      clearTimeout(overallTimer);
      overallTimer = null;
    }
    if (onAbort && input.signal) {
      input.signal.removeEventListener("abort", onAbort);
      onAbort = null;
    }
    for (const page of listened) {
      try {
        if (onDownload) page.off("download", onDownload);
        if (onResponse) page.off("response", onResponse);
        page.off("popup", listen);
      } catch {
        // ignore closed page listener cleanup errors
      }
    }
    listened.clear();
    onDownload = null;
    onResponse = null;
  };

  // Register a named native download listener via page.on() (NOT un-cancellable waitForEvent)
  // so inline downloads cleanly remove the listener in finally with zero leaked waiters!
  if (typeof input.page.on === "function") {
    onDownload = (dl: unknown) => {
      const download = dl as PlaywrightDownloadLike & { page?: () => Page };
      if (typeof download.page === "function" && download.page() !== input.page) {
        return offerBeside({ kind: "download", download }, typeof download.url === "function" ? download.url() : "");
      }
      finishWith({ kind: "download", download });
    };

    onResponse = (res: import("playwright").Response) => {
      if (settled) return;
      try {
        const status = res.status();
        const hdrs = typeof res.headers === "function" ? res.headers() : {};
        const ct = hdrs["content-type"] ?? hdrs["Content-Type"] ?? "";
        const cd = hdrs["content-disposition"] ?? hdrs["Content-Disposition"];
        const resUrl = typeof res.url === "function" ? res.url() : "";
        const normResUrl = normalizeUrlForCorrelation(resUrl);
        const req = typeof res.request === "function" ? res.request() : null;
        const isNav = Boolean(req && typeof req.isNavigationRequest === "function" && req.isNavigationRequest());
        const resType = req && typeof req.resourceType === "function" ? req.resourceType() : "";
        const resFrame = typeof res.frame === "function" ? res.frame() : null;
        const isBeside = typeof resFrame?.page === "function" && resFrame.page() !== input.page;
        // Another window counts for the file that it goes to itself, not for what its page reads.
        if (isBeside ? !isNav : targetFrameRef && resFrame && resFrame !== targetFrameRef) {
          return;
        }
        /** What such a window is refused can be its own matter. It is the reason only when no file comes. */
        const fail = (err: Error) => (isBeside ? void (besideFailure ??= err) : failWith(err));
        const matchesClickedHref = Boolean(expectedHrefNorm && normResUrl && normResUrl === expectedHrefNorm);
        const isFetchOrXhr = resType === "fetch" || resType === "xhr";

        // Classify 401/403 responses triggered by the download click immediately so selector downloads
        // surface AUTH_REQUIRED / BOT_BLOCKED instead of waiting until stepTimeout.
        if (
          (status === 401 || status === 403) &&
          (matchesClickedHref || isNav || resType === "document" || isFetchOrXhr)
        ) {
          void (typeof res.text === "function" ? res.text().catch(() => "") : Promise.resolve(""))
            .then((errSample) => {
              if (settled) return;
              const failure = classifyHttpResponseFailure({
                status,
                body: errSample.slice(0, 16_384),
                finalUrl: resUrl,
                contentType: ct,
                blockIndicators: DEFAULT_BLOCK_INDICATORS,
                checkLoginAndGeo: true,
              });
              const isBlocked =
                failure?.kind === "bot_blocked" ||
                failure?.kind === "rate_limited" ||
                failure?.kind === "geo_restricted";
              if (!isBlocked && (failure?.kind === "auth_required" || status === 401)) {
                fail(
                  new Error(`AUTH_REQUIRED: ${failure?.reason ?? `HTTP ${status} while downloading ${resUrl}`}`),
                );
              } else if (isBlocked) {
                fail(new Error(`BOT_BLOCKED: ${failure.reason}`));
              }
            })
            .catch(() => {});
          return;
        }

        if (status < 200 || status >= 300 || status === 204) return;

        // Attachment responses trigger Playwright's native download event: record their MIME metadata
        // for finalizePlaywrightDownload, and let onDownload claim the file!
        if (isAttachmentContentDisposition(cd)) {
          const meta = { contentType: ct, contentDisposition: cd };
          if (normResUrl) attachmentResponseMeta.set(normResUrl, meta);
          if (!isBeside) lastAttachmentMeta = meta;
          return;
        }

        const mime = normalizeMimeType(ct);

        // If clicking a download link redirected/navigated to an HTML login wall (HTTP 200 text/html),
        // fail cleanly with AUTH_REQUIRED after a brief grace window if no native download fires.
        if ((isNav || resType === "document") && mime === "text/html") {
          void (typeof res.text === "function" ? res.text().catch(() => "") : Promise.resolve(""))
            .then((htmlSample) => {
              if (settled) return;
              const failure = classifyHttpResponseFailure({
                status,
                body: htmlSample.slice(0, 16_384),
                finalUrl: resUrl,
                contentType: ct,
                blockIndicators: DEFAULT_BLOCK_INDICATORS,
                checkLoginAndGeo: true,
              });
              if (failure?.kind !== "auth_required") return;
              if (isBeside) return fail(new Error(`AUTH_REQUIRED: ${failure.reason}`));
              if (!authGraceTimer) {
                authGraceTimer = setTimeout(() => {
                  failWith(new Error(`AUTH_REQUIRED: ${failure.reason}`));
                }, 300);
                if (typeof authGraceTimer.unref === "function") authGraceTimer.unref();
              }
            })
            .catch(() => {});
        }

        // Record metadata for octet-stream/binary navigations too in case Chromium turns them into download events
        if (isNav && (mime === "application/octet-stream" || detectBinaryContent(ct, cd).isBinary)) {
          const meta = { contentType: ct, contentDisposition: cd };
          if (normResUrl) attachmentResponseMeta.set(normResUrl, meta);
          if (!isBeside) lastAttachmentMeta = meta;
        }

        const binaryCheck = detectBinaryContent(ct, cd);
        const matchesExpected = Boolean(
          input.expectedContentTypes?.length && isContentTypeAllowed(mime, input.expectedContentTypes),
        );
        const isUnrelatedSubresource =
          !matchesClickedHref &&
          !isNav &&
          resType !== "document" &&
          !isFetchOrXhr &&
          (resType === "image" ||
            resType === "font" ||
            resType === "media" ||
            resType === "stylesheet" ||
            resType === "script");

        // Never let background page images (e.g. logo.png) hijack a clicked download!
        if (isUnrelatedSubresource) return;

        const isPrimaryBinary =
          matchesClickedHref ||
          ((isNav || resType === "document") && (binaryCheck.isBinary || matchesExpected)) ||
          (isFetchOrXhr &&
            (mime === "application/pdf" ||
              mime === "application/x-pdf" ||
              mime === "application/octet-stream" ||
              mime === "application/zip" ||
              matchesExpected)) ||
          (!resType &&
            (mime === "application/pdf" ||
              mime === "application/x-pdf" ||
              mime === "application/octet-stream" ||
              mime === "application/zip" ||
              matchesExpected));

        if (!isPrimaryBinary) return;
        if (isBeside) return offerBeside({ kind: "response", response: res }, resUrl);

        const priority = matchesClickedHref ? 3 : isNav || resType === "document" ? 2 : 1;
        if (!bestInlineCandidate || priority > bestInlineCandidate.priority) {
          bestInlineCandidate = { response: res, priority };
        }

        // Give Playwright's download event (or a higher-priority navigation/href match) 300ms priority
        if (!inlineGraceTimer) {
          inlineGraceTimer = setTimeout(() => {
            const chosen = bestInlineCandidate?.response ?? res;
            finishWith({ kind: "response", response: chosen });
          }, 300);
          if (typeof inlineGraceTimer.unref === "function") inlineGraceTimer.unref();
        }
      } catch {
        // ignore detached response inspection errors
      }
    };
    listen(input.page);
  }

  overallTimer = setTimeout(() => {
    if (beside) return finishWith(beside.outcome);
    failWith(
      besideFailure ?? new Error(
        `DOWNLOAD_FAILED: Timed out after ${stepTimeout}ms waiting for browser download from "${cleanSelector}".`,
      ),
    );
  }, stepTimeout);
  if (typeof overallTimer.unref === "function") overallTimer.unref();

  if (input.signal) {
    onAbort = () => failWith(new Error("DOWNLOAD_FAILED: Download cancelled."));
    if (input.signal.aborted) onAbort();
    else input.signal.addEventListener("abort", onAbort, { once: true });
  }

  try {
    input.onBeforeTransmit?.();
    const clickBudget = Math.min(stepTimeout, 10_000);
    const clickPromise =
      typeof target.locator === "function"
        ? target.locator(cleanSelector).first().click({ timeout: clickBudget })
        : typeof (input.page as unknown as { click?: (s: string, o?: { timeout?: number }) => Promise<void> }).click === "function"
          ? input.page.click(cleanSelector, { timeout: clickBudget })
          : Promise.reject(new Error("DOWNLOAD_FAILED: Page/target does not support click."));

    clickPromise.then(endPress, () => {});
    // Await click AND race together cleanly via Promise.all so neither can leave an unhandled rejection!
    const [, winner] = await Promise.all([clickPromise, racePromise]);
    cleanup();
    throwIfAborted(input.signal);

    if (winner.kind === "download") {
      const dlUrl = typeof winner.download.url === "function" ? winner.download.url() : "";
      await validateBrowserDownloadUrl(dlUrl, allowLocalhost, input.policyCheck, actionKind);
      const normDlUrl = normalizeUrlForCorrelation(dlUrl);
      const respMeta =
        (normDlUrl ? attachmentResponseMeta.get(normDlUrl) : undefined) ?? lastAttachmentMeta;
      return await stagePlaywrightDownload(
        winner.download,
        {
          contentType: respMeta?.contentType,
          contentDisposition: respMeta?.contentDisposition,
          fallbackUrl: input.page.url?.() || "",
          expectedContentTypes: input.expectedContentTypes,
          classifyHtmlFailure: makeHtmlFailureClassifier(
            dlUrl || input.page.url?.() || "",
            200,
            respMeta?.contentType ?? "",
          ),
        },
        dlOpts,
      );
    }

    const res = winner.response;
    const resUrl = typeof res.url === "function" ? res.url() : input.page.url?.() || "";
    await validateBrowserDownloadUrl(resUrl, allowLocalhost, input.policyCheck, actionKind);
    const hdrs = typeof res.headers === "function" ? res.headers() : {};
    const ct = hdrs["content-type"] ?? hdrs["Content-Type"] ?? "";
    const cd = hdrs["content-disposition"] ?? hdrs["Content-Disposition"];
    const declaredLen = Number(hdrs["content-length"]);
    if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
      throw new Error(
        `DOWNLOAD_TOO_LARGE: Upstream Content-Length (${declaredLen} bytes) exceeds maxDownloadBytes (${maxBytes} bytes).`,
      );
    }
    const req = typeof res.request === "function" ? res.request() : null;
    const isShown = req?.isNavigationRequest?.() === true && req.method() === "GET" && detectBinaryContent(ct, cd).isBinary;
    const bodyBuf = await res.body().catch((err: unknown) => {
      if (isShown) return null;
      throw err;
    });
    throwIfAborted(input.signal);
    if (isShown && !(bodyBuf?.byteLength && detectBinaryContent(ct, cd, bodyBuf).isBinary)) {
      // A browser with a window shows a PDF in a viewer of its own and hands out that page, not the file.
      // The file is asked for once more then, in the same session.
      return await stageDownloadFromPlaywrightPageCore({ ...input, url: resUrl, selector: undefined, onBeforeTransmit: undefined, expectedContentTypes: input.expectedContentTypes?.filter((type) => !/html/i.test(type)) });
    }
    if (bodyBuf!.byteLength > maxBytes) {
      throw new Error(
        `DOWNLOAD_TOO_LARGE: Downloaded file (${bodyBuf!.byteLength} bytes) exceeds maxDownloadBytes (${maxBytes} bytes).`,
      );
    }
    const { effectiveContentType } = validateBinaryPayload(bodyBuf!, {
      contentType: ct,
      contentDisposition: cd,
      expectedContentTypes: input.expectedContentTypes,
      url: resUrl,
      status: res.status(),
      classifyHtmlFailure: makeHtmlFailureClassifier(resUrl, res.status(), ct),
    });
    return stageBinaryFileSafely(
      bodyBuf!,
      {
        url: resUrl,
        contentType: effectiveContentType,
        contentDisposition: cd,
        source: "playwright_response",
      },
      dlOpts,
    );
  } finally {
    cleanup();
  }
}

export async function stageDownloadFromPlaywrightPage(
  input: PlaywrightDownloadStepInput,
): Promise<StagedBinaryDownload> {
  // Serialize selector-based downloads per page; URL-only APIRequestContext fetches are independent.
  if (!input.url && input.selector) {
    return withSerializedPageDownload(input.page, () => stageDownloadFromPlaywrightPageCore(input));
  }
  return stageDownloadFromPlaywrightPageCore(input);
}

/**
 * Downloads a binary file (PDF, PNG, CSV, ZIP, etc.) using an active Playwright page/context.
 * Supports BOTH:
 * 1) Authenticated URL fetch via `page.context().request.get()` with per-hop SSRF/policy redirect checks
 *    (works for inline PDFs and images that Chromium would otherwise display inside its viewer).
 * 2) Clicking a DOM selector with simultaneous named native download listener (`saveAs()`) AND
 *    correlated inline binary response capture fallback.
 */
export async function downloadFromPlaywrightPage(
  input: PlaywrightDownloadStepInput,
): Promise<DownloadedFile> {
  const staged = await stageDownloadFromPlaywrightPage(input);
  return staged.commit();
}

/** How long a page may go on after a sign that nobody is signed in, before the site is asked about it. */
const SIGNED_OUT_PATIENCE_MS = 4_000;

/**
 * An app can send somebody who is signed out to its login page and back within a moment, and then show
 * nothing at all. Tells since when the page has given such a sign: it passed a login address, or its own
 * site refused a request for want of a sign-in.
 */
async function watchForSignOut(page: Page, host: string): Promise<() => number | undefined> {
  if (typeof page.on !== "function") return () => undefined;
  const { isLoginAddress } = await import("./live-login-capture.js");
  let since: number | undefined;
  page.on("framenavigated", (frame) => {
    if (frame === page.mainFrame() && isLoginAddress(frame.url())) since = Date.now();
  });
  page.on("response", (res) => {
    if (res.status() === 401 && URL.canParse(res.url()) && isSameSiteHost(new URL(res.url()).hostname, host)) since ??= Date.now();
  });
  return () => since;
}

/**
 * Waits for an element of the person's own page. A login form in its place ends the wait at once, and a
 * page that has given a sign of a sign-out ends it early. Returns whether the element is there.
 */
async function appearsUnlessSignedOut(page: Page, selector: string, timeoutMs: number, signedOutSince: () => number | undefined): Promise<boolean> {
  const { showsLoginForm } = await import("./live-login-capture.js");
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    if (await page.waitForSelector(selector, { timeout: Math.min(600, Math.max(1, until - Date.now())) }).then(() => true, () => false)) return true;
    if (await showsLoginForm(page).catch(() => false)) throw new Error("AUTH_REQUIRED: The page asks to sign in.");
    // Only a sign: an app can renew its sign-in the same way. So the site is asked, and the person is not.
    if (Date.now() - (signedOutSince() ?? Infinity) > SIGNED_OUT_PATIENCE_MS) throw new Error("The page stays empty, as it does for somebody who is signed out.");
  }
  return false;
}

async function countRows(page: Page, selector: string): Promise<number> {
  if (typeof page.evaluate !== "function") return 0;
  return page.evaluate((s: string) => document.querySelectorAll(s).length, selector).then((n) => Number(n) || 0, () => 0);
}

const readRows = (page: Page, selector: string): Promise<string[] | null> =>
  typeof page.evaluate !== "function"
    ? Promise.resolve(null)
    : page
        .evaluate((s: string) => Array.from(document.querySelectorAll(s)).slice(0, 30).map((e) => (e as HTMLElement).innerText ?? ""), selector)
        .then((rows) => (Array.isArray(rows) ? rows : null), () => null);

/** What the list looked like before the last step, and what was typed in that step. */
interface BeforeStep {
  rows: string[] | null;
  typed?: string;
}

/** All waits of a run for its rows together. A list that never stands still is read as it is then. */
const ROWS_SETTLE_MS = 8_000;

/**
 * Waits after a step until the page shows its result. A search box often waits a moment itself, and until
 * then the old rows stand there as if they were the answer. They count as the answer only when each of them
 * has the word that was typed, when the page asks for nothing more, or when nothing has changed for long.
 * Prices and timers in the rows go on changing, so numbers alone are no change.
 */
async function rowsHaveSettled(page: Page, selector: string, until: number, activity: PageActivity | null, before?: BeforeStep): Promise<void> {
  if (typeof page.waitForTimeout !== "function") return;
  const same = (a: string[] | null, b: string[] | null) => JSON.stringify(a) === JSON.stringify(b);
  const words = (rows: string[] | null) => rows?.map((r) => r.replace(/\p{N}+/gu, "#")) ?? null;
  const typed = before?.typed?.trim().toLowerCase();
  const start = Date.now();
  let changedAt = start;
  let last = await readRows(page, selector);
  while (Date.now() < until) {
    await page.waitForTimeout(120);
    const now = await readRows(page, selector);
    if (!same(words(now), words(last))) changedAt = Date.now();
    last = now;
    const isAnswer = Boolean(typed && now?.every((r) => r.toLowerCase().includes(typed)));
    const isOld = before?.rows != null && !isAnswer && (same(now, before.rows) || Boolean(typed && same(words(now), words(before.rows))));
    const spent = Date.now() - start;
    const patience = !isOld ? 700 : (activity?.quietFor() ?? 0) >= 1_500 ? 2_000 : 5_000;
    if (Date.now() - changedAt >= 600 && spent >= patience) return;
  }
}

/** The page that an action begins on: the one it was saved for, or another one of the same site that was asked for. */
export function startPageOf(step: Extract<DomStep, { action: "goto" }>, params: Record<string, string | number | boolean>): string {
  const own = interpolateTemplate(step.urlTemplate, params, true);
  const asked = step.pageInput ? String(params[step.pageInput] ?? "").trim() : "";
  if (!asked) return own;
  const url = URL.canParse(asked, own) ? new URL(asked, own) : null;
  if (!url || url.origin !== new URL(own).origin || url.username || url.password) {
    throw new Error(`OFF_SITE_PAGE: ${step.pageInput} has to be a page of ${new URL(own).origin}.`);
  }
  return url.toString();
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
  const allowLocal = isLocalhostAllowedByEnv();
  let cdpConn: Awaited<ReturnType<typeof connectToLocalCdp>> | null = null;
  let profileConn: PersistentProfileConnection | null = null;
  let isolatedContext: BrowserContext | null = null;
  let closeWindow: (() => Promise<void>) | undefined;
  let ssrfGuard: { dispose: () => void } | null = null;
  let page: import("playwright").Page | null = null;
  let onNavResponse: ((res: import("playwright").Response) => void) | null = null;
  let onMainFrameNavigated: ((frame: Frame) => void) | null = null;
  let onNavDownload: ((dl: unknown) => void) | null = null;
  let browserMode: "playwright" | "cdp" | "profile" = "playwright";
  const stagedDownloads: StagedBinaryDownload[] = [];
  let handOffStagedToCaller = false;
  let committedAllStaged = false;
  let didTransmitDomStep = false;
  let injectedSessionCookieKeys: string[] | undefined;
  let observedSessionRevision: number | undefined;
  let capturedSessionRevision: number | undefined;
  let sessionCaptured = false;
  // A recipe is a read unless the caller established otherwise. `allowMutatingStepsInCdp` is only
  // set once the write policy has approved the action.
  const isReadOnlyRun =
    opts.actionKind !== "write" &&
    !(opts.actionKind === undefined && opts.allowMutatingStepsInCdp === true);
  /** Until the first step that presses or types something. */
  let isOnlyOpened = true;
  /** Since a step that pressed something other than a search. */
  let hasPressed = false;
  let rowsBeforePress: string[] | null = null;
  let held: string | undefined;
  /** What was typed last, and what the list was before that. */
  let search: { text: string; rows: string[] | null; held?: string } | undefined;
  let rowsAtFirst = 0;
  let watch = null as PressWatch | null;
  let pressedOn: DomRunResult["pressedOn"];
  /** The first page as the site sent it, and the same once it is known that it says all that stands with the button. */
  let firstPage: { url: string; html: string } | undefined;
  let sentPage: SentPage | undefined;
  let changes: ChangeWatch | null = null;
  let changedOnTheWay: string | undefined;
  /** A box over the page was answered in this run. What came of it is not part of the last request. */
  let hasAnsweredBox = false;
  /** What the page that is opened to see it said before anything was done. Null when it could not be read. */
  let checkBefore: Awaited<ReturnType<typeof PressWatch.open>> | null = null;
  let beforeStep: BeforeStep | undefined;
  let rowsUntil: number | undefined;
  let pageBlockReason: string | null = null;
  const throwIfPageBlocked = () => {
    if (pageBlockReason) throw new Error(pageBlockReason);
  };

  const captureIsolatedSession = async (): Promise<void> => {
    if (sessionCaptured) return;
    if (!isolatedContext || !didTransmitDomStep || !opts.sessionManager || !opts.sessionDomain) {
      return;
    }
    sessionCaptured = true;
    // Without a saved session, only steps that sign in may create one.
    const signsIn = tier2.steps.some((s) => s.action === "fill" && /pass/i.test(s.selector ?? ""));
    if (observedSessionRevision === undefined && !signsIn) return;
    try {
      const cap = await opts.sessionManager.captureFromPlaywrightContext(
        isolatedContext,
        opts.sessionDomain,
        {
          profile: opts.sessionProfile,
          verify: false,
          reconcileDeletions: true,
          baselineCookieKeys: injectedSessionCookieKeys,
          ...(observedSessionRevision !== undefined
            ? { expectedRevision: observedSessionRevision }
            : {}),
        },
      );
      if (cap?.metadata?.revision) {
        capturedSessionRevision = cap.metadata.revision;
      }
    } catch {
      // non-fatal capture failure
    }
  };

  try {
    if (cdpUrl) {
      cdpConn = await connectToLocalCdp(cdpUrl, {
        reuseExistingPage: opts.reuseExistingPage,
      });
      page = cdpConn.page;
      browserMode = "cdp";
    } else if (opts.useProfile) {
      const { openSavedBrowser } = await import("./session-browser.js");
      profileConn = await openSavedBrowser(baseOrigin, { sessionManager: opts.sessionManager });
      page = profileConn.page;
      browserMode = "profile";
    } else {
      const hasDownloadStep = tier2.steps.some((s) => s.action === "download");
      const sessStatus =
        opts.sessionManager && opts.sessionDomain
          ? opts.sessionManager.getStatus(opts.sessionDomain, opts.sessionProfile)
          : null;
      if (opts.window) {
        const { openWindow } = await import("./browser-window.js");
        const own = await openWindow({ withSignIn: Boolean(opts.sessionManager && opts.sessionDomain) });
        isolatedContext = own.context;
        closeWindow = own.close;
      } else {
        isolatedContext = await createIsolatedContext({
          allowImages: hasDownloadStep,
          fingerprint: sessStatus?.config.fingerprint,
        });
      }
      if (opts.sessionManager && opts.sessionDomain) {
        const injected = await opts.sessionManager.injectIntoPlaywrightContext(
          isolatedContext,
          opts.sessionDomain,
          opts.sessionProfile,
        );
        injectedSessionCookieKeys = injected.injectedCookieKeys;
        if (injected.revision > 0) {
          observedSessionRevision = injected.revision;
        }
      }
      page = await isolatedContext.newPage();
    }

    // Nothing of the person is in this browser, so the page opens as it does for anybody.
    const isVisitor = isolatedContext !== null && observedSessionRevision === undefined && !injectedSessionCookieKeys?.length;
    let lastPageStatus = 200;
    let isAsking = false;
    let isLookedAt = false;
    const opened = page;
    opened.on("response", (r) => {
      if (r.request().isNavigationRequest() && r.frame() === opened.mainFrame()) lastPageStatus = r.status();
    });
    // Install unified page/context SSRF & popup guards on ALL DOM execution paths
    ssrfGuard = await installPageSsrfGuards(page, {
      isolatedContext: browserMode !== "cdp",
      ...(closeWindow ? { isShared: true } : {}),
      allowSafePopups: false,
      allowLocalhost: allowLocal,
      preservePageGlobals: Boolean(cdpConn && !cdpConn.createdPage),
      policyCheck: opts.policyCheck,
      cwd: opts.cwd,
      policyPath: opts.policyPath,
      skipPolicy: opts.skipPolicy,
      actionKind: opts.actionKind,
      blockStateChanges: isReadOnlyRun,
      // The check at the door of a site is a form that the page sends by itself. Behind it the window only reads:
      // the person may have signed in there.
      isAtCheck: () => opts.window === true && isVisitor && (isAsking || (!isLookedAt && [202, 403, 405, 429, 503].includes(lastPageStatus))),
      ...(opts.isOwnPage || (isVisitor && !opts.window) ? { ownVisit: () => (isOnlyOpened ? new URL(baseOrigin).hostname : undefined) } : {}),
      // Only for reading. A run that changes something sends nothing that it was not told to.
      ...(isVisitor && isReadOnlyRun
        ? {
            atDoor: () => {
              if (!isOnlyOpened || ![202, 403, 429, 503].includes(lastPageStatus) || !page || !URL.canParse(page.url())) return undefined;
              const { host, pathname } = new URL(page.url());
              return `${host}${pathname}`;
            },
          }
        : {}),
      hasPressed: () => hasPressed,
      onHeld: (reason, isNamed, body) => {
        if (isNamed) held ??= reason;
        // A counter beside the search is held back as well, and says nothing about it.
        if (search && carriesWords(body, search.text)) search.held ??= reason;
      },
      onNavigationBlock: (reason) => {
        if (isFatalPageBlock(reason)) pageBlockReason ??= reason;
      },
    });

    const hasMutatingStep = tier2.steps.some(isMutatingDomStep);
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
          const hdrs = typeof res.headers === "function" ? res.headers() : {};
          const cd = hdrs["content-disposition"] ?? hdrs["Content-Disposition"];
          // Attachment downloads and 204 responses never commit a document to mainFrame
          if (st === 204 || isAttachmentContentDisposition(cd)) {
            return;
          }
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
      // Clear pendingNav if Chromium converts a main-frame navigation (e.g. application/octet-stream
      // without Content-Disposition: attachment) into a native download event!
      onNavDownload = (dl: unknown) => {
        try {
          const dlObj = dl as { url?: () => string } | null;
          const dlUrl = normalizeNavUrl(typeof dlObj?.url === "function" ? dlObj.url() : "");
          if (navState.pendingNav && (!dlUrl || navState.pendingNav.url === dlUrl)) {
            navState.pendingNav = null;
          }
        } catch {
          // ignore
        }
      };
      activePage.on("download", onNavDownload);
    }
    // Persist durable ledger SENT marker strictly on the FIRST dispatch-capable step (NEVER during
    // browser launch or leading local `waitMs` steps).
    let persistNotified = false;
    /** The last press is what does it. A run that stops before it has done nothing. */
    let isBeforeLastPress = false;
    const notifyPersistSent = () => {
      if (isBeforeLastPress) return;
      if (!persistNotified) {
        persistNotified = true;
        opts.onBeforeSteps?.();
      }
    };
    let transmitNotified = false;
    const notifyBeforeStep = () => {
      if (isBeforeLastPress) return;
      didTransmitDomStep = true;
      if (!transmitNotified) {
        transmitNotified = true;
        opts.onBeforeTransmit?.();
      }
    };
    const usedPaths = new Set<string>();
    const baseDlOpts: BinaryDownloadOptions = {
      saveTo: opts.saveTo,
      downloadDir: opts.downloadDir,
      allowedDownloadRoots: opts.allowedDownloadRoots,
      maxDownloadBytes: opts.maxDownloadBytes,
      usedPaths,
      signal: opts.signal,
    };

    if (tier2.shows) followSockets(page);
    const activity = (opts.isOwnPage || hasMutatingStep) && typeof page.on === "function" ? trackPageActivity(page) : null;
    const { contract } = opts;
    const asks = contract && typeof page.on === "function" ? (activity ?? trackPageActivity(page)) : null;
    // An action that knows what the page shows afterwards needs no rows.
    const { shows } = tier2;
    const lastPressAt = shows ? tier2.steps.map((s) => s.action === "click" || s.action === "press").lastIndexOf(true) : -1;
    const moved: NonNullable<DomRunResult["moved"]> = [];
    const settleRows = (selector: string) => rowsHaveSettled(activePage, selector, (rowsUntil ??= Date.now() + ROWS_SETTLE_MS), activity, beforeStep);
    /** What the site answered with can be another site, and what was entered is not meant for that one. */
    const stayOnSite = () => {
      const start = tier2.steps[0];
      if (!shows || start?.action !== "goto") return;
      const home = new URL(start.urlTemplate).hostname;
      const { hostname } = new URL(activePage.url());
      if (!isSameSiteHost(hostname, home) && !tier2.hosts?.includes(hostname)) throw new Error(`LEFT_SITE: The page led to ${hostname}, so nothing was typed or pressed there.`);
    };
    /** Anything that was changed on the way counts as sent, also when the last press never comes. */
    const noteChange = (what: string) => {
      if (hasPressedLast) return;
      changedOnTheWay ??= what;
      const before = isBeforeLastPress;
      isBeforeLastPress = false;
      notifyPersistSent();
      notifyBeforeStep();
      isBeforeLastPress = before;
    };
    let hasPressedLast = false;
    /** From the first press on, the page may lead on to others. */
    let hasPressedAny = false;
    /** How much was asked of the site by what came before the last press. */
    let askedBefore = 0;
    const onPress = () => {
      changes?.noteFilling(false);
      hasPressedAny = true;
      hasPressedLast = !isBeforeLastPress;
      if (hasPressedLast) askedBefore = changes?.asked.length ?? 0;
      if (isBeforeLastPress) changes?.notePress();
      notifyPersistSent();
      notifyBeforeStep();
    };
    const startWatch = async (control?: Pick<FoundControl, "says"> | null) => {
      // Pressed now, nobody would see any more what the site answers.
      if (opts.deadlineAt !== undefined && opts.deadlineAt - Date.now() < 4_000) throw new Error("TOO_LITTLE_TIME: The page took so long that no time was left to see what the site answers. Give it more time.");
      watch = await PressWatch.start(activePage, tier2.seen?.hosts);
      sentPage = undefined;
      if (isElsewhere) pressedOn = { page: activePage.url(), heading: await headingNow(), beside: ((await control?.says())?.beside.join(" · ") ?? "").slice(0, 300) };
      const withoutHash = (url: string) => url.split("#")[0]!;
      if (isElsewhere || !tier2.request || !firstPage || withoutHash(firstPage.url) !== withoutHash(activePage.url())) return;
      const said = await control?.says();
      if (!said || !standsIn(firstPage.html, [...said.heading.split("\n"), ...said.beside, ...said.around].filter(Boolean))) return;
      const asked = await activePage.evaluate(() => performance.getEntriesByType("resource").flatMap((e) => (/^(?:xmlhttprequest|fetch|beacon)$/.test((e as PerformanceResourceTiming).initiatorType) ? [e.name] : []))).catch(() => null);
      const { hostname } = new URL(firstPage.url);
      // Whatever stands on the page and not in what the site sent for it came another way, and the page that is looked at
      // alone would be the same for somebody else.
      const visible = visibleHtml(firstPage.html);
      if (!said.rest || !standsInPage(said.kept, said.rest, (pieces) => standsIn(firstPage!.html, pieces), (visible.match(/\schecked\b|aria-(?:checked|pressed|selected)="?true|aria-current/gi) ?? []).length)) return;
      sentPage = { html: firstPage.html, hasAsked: asked === null || asked.some((url) => URL.canParse(url) && isSameSiteHost(new URL(url).hostname, hostname)) };
    };
    const [begin] = tier2.steps;
    // The address of the page it was saved on is no other page.
    const [askedFor, savedOn] = begin?.action === "goto" && begin.pageInput !== undefined ? [startPageOf(begin, params), startPageOf(begin, { ...params, [begin.pageInput]: "" })] : [];
    const isElsewhere = askedFor !== undefined && savedOn !== undefined && !mayBeSamePage(askedFor, savedOn);
    const headingNow = () => activePage.evaluate(() => [...document.querySelectorAll<HTMLElement>("h1")].find((h) => h.checkVisibility())?.innerText || document.title).then((says) => says.replace(/\s+/g, " ").trim().slice(0, 200), () => "");
    /** A site can lead to another page than the one that was asked for: another person, or its front page. */
    const stayOnPage = async () => {
      if (!shows || !isElsewhere || hasPressedAny) return;
      const [url, status] = [activePage.url(), navState.committedStatus];
      const isIt = isPageAskedFor(askedFor, url, savedOn);
      if (isIt && status < 400) return;
      const says = (await headingNow()).slice(0, 80);
      const named = says ? ` ("${says}")` : "";
      const { pathname, search } = new URL(url);
      throw new Error(isIt ? `OTHER_PAGE: The page that was asked for answers with status ${status}${named}, so nothing was typed or pressed there.` : `OTHER_PAGE: The page that was asked for led to ${`${pathname}${search}`.slice(0, 200)}${named}, so nothing was typed or pressed there. If that is the page that is meant, ask for its own address.`);
    };
    /** What this run has typed and chosen so far, cut like what was kept of it when it was taught. */
    const filledIn: string[] = [];
    const firstField = tier2.steps.findIndex((s) => s.action === "fill" || s.action === "select");
    const firstUnseen = firstField >= 0 && isWithoutRest({ tier2_dom: tier2 }) && !tier2.steps.slice(0, firstField).some((s) => s.action === "click" || s.action === "press") ? firstField : -1;
    /** The control of a step that knows what it is called, also where it moved to. */
    const controlOf = async (step: Extract<DomStep, { action: "fill" | "select" | "click" | "press" }>, index: number, waitMs?: number) => {
      if (!shows && !step.control) return null;
      stayOnSite();
      await stayOnPage();
      const name = step.control && interpolateTemplate(step.control.name, params, false);
      const found = await findControl(activePage, { index, isElsewhere, canAsk: shows !== undefined, entered: filledIn, ...(index === firstUnseen ? { isUnseen: true } : {}), ...step, ...(name ? { control: { ...step.control!, name } } : { control: undefined }) }, waitMs);
      if (found.movedTo) moved.push({ index, selector: found.movedTo });
      return found;
    };
    if (shows && tier2.check && lastPressAt >= 0) {
      const url = new URL(tier2.check);
      if (!isSameSiteHost(url.hostname, new URL(baseOrigin).hostname)) throw new Error("OFF_SITE_PAGE: The page to look at belongs to another site.");
      if (isStateChangingGetUrl(url.href)) throw new Error("UNSAFE_PAGE: The page to look at may change something when it is opened.");
      opts.policyCheck?.(url.href, "read");
      await assertSafePublicUrl(url.href, { allowLocalhost: allowLocal });
      // What stands in the cart already tells nothing about this time.
      checkBefore = await PressWatch.open(activePage, url.href).catch(() => null);
    }
    const signedOutSince = opts.isOwnPage ? await watchForSignOut(page, new URL(baseOrigin).hostname) : () => undefined;
    for (const [index, step] of tier2.steps.entries()) {
      isBeforeLastPress = index < lastPressAt;
      throwIfAborted(opts.signal);
      throwIfPageBlocked();
      if (isOnlyOpened && isMutatingDomStep(step)) {
        // What an app is still loading would be stopped halfway, so it may finish first.
        if (opts.isOwnPage && activity && "selector" in step && step.selector) {
          const patience = opts.deadlineAt === undefined ? 8_000 : Math.max(8_000, (opts.deadlineAt - Date.now()) / 2);
          // Without the element the step would only wait for it once more.
          if (!(await appearsUnlessSignedOut(activePage, step.selector, patience, signedOutSince))) throw new Error(`The page did not show ${step.selector}.`);
          await activity.settle({ minMs: 200, maxMs: 5_000 });
        }
        isOnlyOpened = false;
        rowsAtFirst = tier2.itemSelector && !shows ? await countRows(activePage, tier2.itemSelector) : 0;
      }
      if (shows && isMutatingDomStep(step)) {
        // A button that is there already may do nothing before the page has loaded all of its scripts.
        await activePage.waitForLoadState("load", { timeout: 10_000 }).catch(() => {});
        await activity?.settle({ minMs: 300, maxMs: 4_000 });
        // What the page sends before anything was done on it is its own affair.
        if (index < lastPressAt) changes ??= new ChangeWatch(activePage, noteChange);
      }
      if (tier2.itemSelector && !shows && isMutatingDomStep(step)) {
        beforeStep = {
          rows: await readRows(activePage, tier2.itemSelector),
          ...(step.action === "fill" ? { typed: interpolateTemplate(step.valueTemplate, params, false) } : beforeStep?.typed ? { typed: beforeStep.typed } : {}),
        };
      }
      if (step.action === "fill" && !shows) {
        search = { text: interpolateTemplate(step.valueTemplate, params, false), rows: tier2.itemSelector ? await readRows(activePage, tier2.itemSelector) : null };
      }
      if (!hasPressed && mayPressAChange(tier2.steps, index)) {
        rowsBeforePress = tier2.itemSelector && !shows ? await readRows(activePage, tier2.itemSelector) : null;
        hasPressed = true;
      }
      switch (step.action) {
        case "goto": {
          const url = startPageOf(step, params);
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
            timeout: shows ? 40_000 : 20_000,
          });
          if (shows && tier2.request && index === 0 && gotoRes) {
            const html = await gotoRes.text().catch(() => "");
            if (html && html.length <= 3_000_000) firstPage = { url: gotoRes.url(), html };
          }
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
          if (opts.window) {
            const { asksForPerson, waitForPerson } = await import("./browser-window.js");
            isAsking = await asksForPerson(activePage);
            await waitForPerson(activePage).finally(() => {
              isAsking = false;
              isLookedAt = true;
            });
          }
          break;
        }
        case "waitForSelector": {
          // The list was there before the search. When its rows are gone, nothing matched, and none will come.
          if (rowsAtFirst > 0 && step.selector === tier2.itemSelector) {
            await settleRows(step.selector);
            beforeStep = undefined;
            break;
          }
          if (opts.isOwnPage) {
            await appearsUnlessSignedOut(activePage, step.selector, step.timeoutMs, signedOutSince);
            break;
          }
          // Passive selector wait does NOT dispatch network or browser mutations
          await activePage
            .waitForSelector(step.selector, { timeout: step.timeoutMs })
            .catch(() => {});
          break;
        }
        case "fill": {
          const val = interpolateTemplate(step.valueTemplate, params, false);
          assertZeroPciDomStep(step, val);
          if (step.asIs !== undefined && step.asIs === val) {
            await noteTyped(activePage.locator(step.selector).first());
            break;
          }
          const found = await controlOf(step, index);
          // This one sends while it is filled in, so it gets the last look that a button gets.
          changes?.noteFilling(true);
          if (step.control?.rest !== undefined && found && !(await found.isStill())) throw new Error("STEP_NOT_FOUND: What stands beside the field changes all the time, so it is not clear for whom it would be filled in.");
          const field = found?.at;
          notifyPersistSent();
          notifyBeforeStep();
          await (field ? field.fill(val, { timeout: 8000 }) : activePage.fill(step.selector, val, { timeout: 8000 }));
          if (field) await noteTyped(field);
          filledIn.push(val.slice(0, 200));
          break;
        }
        case "select": {
          const val = interpolateTemplate(step.valueTemplate, params, false);
          assertZeroPciDomStep(step, val);
          const found = await controlOf(step, index);
          changes?.noteFilling(true);
          if (step.control?.rest !== undefined && found && !(await found.isStill())) throw new Error("STEP_NOT_FOUND: What stands beside the list changes all the time, so it is not clear for whom it would be chosen.");
          const list = found?.at;
          notifyPersistSent();
          notifyBeforeStep();
          await (list ? list.selectOption(val, { timeout: 8000 }) : activePage.selectOption(step.selector, val, { timeout: 8000 }));
          if (list) await noteTyped(list);
          filledIn.push(val.slice(0, 200));
          break;
        }
        case "click": {
          assertZeroPciDomStep(step);
          const { checkPaymentClick } = await import("./act-session.js");
          const beforeCover = async (el: ElementHandle<Element>) => {
            const asksForMoney = await checkPaymentClick(activePage, el);
            if (asksForMoney) return `${asksForMoney.errorCode}: ${asksForMoney.error}`;
            // What the box sends has changed something, also when the last press never comes.
            hasAnsweredBox = true;
            changes ??= new ChangeWatch(activePage, noteChange);
            changes.notePress();
            return null;
          };
          for (let tries = 1; ; tries++) {
            // It may not be there this time, and whether it can be left out is not for a program to say.
            const button = await controlOf(step, index, step.maybe && shows ? 4_000 : undefined).catch(async (err: unknown) => {
              // That it asks for money now is more important than what else has changed beside it.
              const pays = err instanceof StepQuestion && err.only ? await checkPaymentClick(activePage, err.only) : null;
              throw pays?.errorCode === "PAYMENT_HANDOFF_REQUIRED" ? new Error(`${pays.errorCode}: ${pays.error}`) : err;
            });
            if (!button || !shows) {
              if (index === lastPressAt) await startWatch();
              onPress();
              await (button ? pressControl(activePage, button.at) : activePage.click(step.selector, { timeout: 8000 }));
              break;
            }
            // The page may ask for money today where it did not before.
            const pays = await checkPaymentClick(activePage, button.at);
            if (pays) throw new Error(`${pays.errorCode}: ${pays.error}`);
            let isPressing = false;
            let hasChanged = false;
            const before = async () => {
              if (index === lastPressAt) await startWatch(button);
              await stayOnPage();
              // The last look before the press: a page can fill the same row with somebody else at any moment.
              if (!(await button.isStill())) {
                hasChanged = true;
                throw new Error("STEP_NOT_FOUND: What stands beside the button changes all the time, so it is not clear what would be pressed.");
              }
              isPressing = true;
              // It counts as sent from the press on, and not when something lies over the button.
              onPress();
            };
            try {
              await pressControl(activePage, button.at, { onPress: before, beforeCover, covers: [...(tier2.seen?.covers ?? []), ...(hasPressedAny ? [] : (opts.siteBoxes ?? []))] });
              // Something else stood there when the press arrived, so it did not reach the page.
              if (!(await button.wasHeld())) break;
              [hasChanged, isPressing] = [true, false];
              throw new Error("STEP_NOT_FOUND: What stands beside the button changes all the time, so it is not clear what would be pressed.");
            } catch (err) {
              if (err instanceof StepQuestion && err.asked.about === "cover" && !hasPressedAny) err.asked.isAtStart = true;
              // Some pages are built anew while they load. Then the button is another element with the same name.
              const isGone = !isPressing && !(err instanceof StepQuestion) && (hasChanged || (await button.at.count().catch(() => 1)) === 0);
              if (!isGone || tries >= 3) throw err;
              watch?.stop();
              watch = null;
            }
          }
          break;
        }
        case "press": {
          assertZeroPciDomStep(step);
          const { checkPaymentKeyPress } = await import("./act-session.js");
          const field = await controlOf(step, index).catch(async (err: unknown) => {
            // As with a button: that the page asks for money now is more important than what else has changed on it.
            const only = err instanceof StepQuestion ? err.only : undefined;
            const pays = only && (await only.focus({ timeout: 2_000 }).then(() => true, () => false)) ? await checkPaymentKeyPress(activePage, step.key) : null;
            throw pays?.errorCode === "PAYMENT_HANDOFF_REQUIRED" ? new Error(`${pays.errorCode}: ${pays.error}`) : err;
          });
          const at = field?.at;
          if (at && shows) {
            await at.focus({ timeout: 4_000 });
            const pays = await checkPaymentKeyPress(activePage, step.key);
            if (pays) throw new Error(`${pays.errorCode}: ${pays.error}`);
          }
          if (index === lastPressAt) await startWatch(field);
          await stayOnPage();
          if (field && !(await field.isStill())) throw new Error("STEP_NOT_FOUND: What stands beside the field changes all the time, so it is not clear what would be sent.");
          onPress();
          await (at ? pressKey(activePage, at, step.key) : activePage.press(step.selector, step.key, { timeout: 8000 }));
          if (await field?.wasHeld()) throw new Error("STEP_NOT_FOUND: What stands beside the field changes all the time, so it is not clear what would be sent.");
          break;
        }
        case "waitMs": {
          await activePage.waitForTimeout(step.ms);
          break;
        }
        case "download": {
          const renderedUrl = step.urlTemplate
            ? interpolateTemplate(step.urlTemplate, params, true)
            : undefined;
          const filenameHint = step.filenameTemplate
            ? interpolateTemplate(step.filenameTemplate, params, false)
            : undefined;
          const staged = await stageDownloadFromPlaywrightPage({
            page: activePage,
            target: activePage,
            url: renderedUrl,
            selector: step.selector,
            expectedContentTypes: step.expectedContentTypes,
            timeoutMs: step.timeoutMs,
            deadlineAt: opts.deadlineAt,
            allowLocalhost: allowLocal,
            policyCheck: isReadOnlyRun ? readOnlyDownloadCheck(opts.policyCheck) : opts.policyCheck,
            actionKind: opts.actionKind ?? "read",
            onBeforeTransmit: () => {
              notifyPersistSent();
              notifyBeforeStep();
            },
            ...baseDlOpts,
            ...(filenameHint ? { filenameHint } : {}),
          });
          stagedDownloads.push(staged);
          break;
        }
      }
    }

    // The rows from before the last step still stand there for a moment. Read too early, they would be
    // returned as the answer to a search that they do not belong to.
    if (!isOnlyOpened && tier2.itemSelector && !shows) await settleRows(tier2.itemSelector);
    let worked: Record<string, string> | null = null;
    let verdict: Verdict | undefined;
    const entered = enteredFrom(params);
    if (shows && watch && tier2.check) {
      // The page itself says nothing. As a person does, the page is opened where it can be seen.
      stayOnSite();
      // It leaves the page only when nothing more is asked for. What is sent a moment after the press would be cut off.
      await watch.settle(35_000, { minMs: 2_500, backgroundMs: 35_000 });
      const said = await watch.look({ isLast: true });
      verdict = judge(tier2, bothSay(said, await watch.lookAt(tier2.check, checkBefore)), entered);
      if (verdict.is === "worked") worked = toItem(verdict.said);
    } else if (shows && watch) {
      const start = Date.now();
      const until = Math.min(start + 10_000, (opts.deadlineAt ?? Infinity) - 1_500);
      const latest = Math.min(until + 25_000, (opts.deadlineAt ?? Infinity) - 1_500);
      let [before, since] = ["", start];
      for (;;) {
        // Many pages say "added" at once and take it back when the site has said no.
        const news = await watch.look();
        const isOpen = watch.openChanges().some((what) => !isKnownFact(tier2, what));
        verdict = judge(tier2, news, entered);
        if (verdict.is === "failed") break;
        const now = Date.now();
        // Where it is read back afterwards, its words do not decide. But the page has to have sent all that it sent when it
        // was taught, because some ask first and save a moment later, and what a closed page still wanted to send is lost.
        if (opts.isReadBack && verdict.is !== "worked" && !isOpen && !watch.isWaiting() && watch.answeredAt && now - watch.answeredAt >= 1_000 && hasSent(tier2, news) && (watch.age >= WATCH_MS || (!tier2.request && !watch.mayGoOn && hasSentAll(tier2, news)))) break;
        if (verdict.is === "worked") {
          const answered = watch.answeredAt || start;
          // A page that is closed too soon cannot send what it sends a moment later. And whether the last request was
          // the only one can only be said after watching for a while.
          const hasAll = watch.age >= WATCH_MS || (!tier2.request && !watch.mayGoOn && hasSentAll(tier2, news));
          if (!isOpen && hasAll && now - answered >= 500 && (!watch.isWaiting() || now - answered >= 3_000)) break;
        } else {
          const says = `${verdict.isProofBack} ${verdict.lines.join("\n")}`;
          if (says !== before) [before, since] = [says, now];
          // It says something new, and goes on saying it. A slow site gets longer, as long as it has not answered.
          if (!isOpen && !watch.isWaiting() && hasSent(tier2, news) && now - since > (verdict.isProofBack ? 1_500 : 3_500) && verdict.lines.length > 0) break;
        }
        if (now >= (isOpen || watch.isWaiting() ? latest : until)) {
          verdict = judge(tier2, await watch.look({ isLast: true }), entered);
          break;
        }
        await activePage.waitForTimeout(250);
      }
      if (verdict.is === "worked") worked = toItem(verdict.said);
    }
    const seenPress = await watch?.result();
    const press = seenPress && { ...seenPress, hasEarlier: hasAnsweredBox || askedBefore > 0, ...(sentPage ? { sentPage } : {}) };
    // What the button asked for was held back, and the page shows what it showed before. That is no answer.
    if (tier2.itemSelector && !shows && (held || search?.held)) {
      const now = await readRows(activePage, tier2.itemSelector);
      const isAsBefore = (rows: string[] | null) => JSON.stringify(now) === JSON.stringify(rows);
      if (held && hasPressed && isAsBefore(rowsBeforePress)) throw new Error(held);
      const text = search?.text.trim().toLowerCase();
      if (search?.held && text && isAsBefore(search.rows) && !now?.every((row) => row.toLowerCase().includes(text))) throw new Error(search.held);
    }

    const hasRowsToRead = Boolean(tier2.itemSelector?.trim()) && Object.keys(tier2.fields ?? {}).length > 0;
    const readList = (from: string, url: string) =>
      hasRowsToRead ? extractFromHtml(from, tier2.itemSelector, tier2.fallbackItemSelectors, tier2.fields, url, limit, tier2.dedupeBy, { pageUrl: url }) : [];
    const isAnswer = (from: string) => !contract || !hasRowsToRead || stagedDownloads.length > 0 || verifyOutput(readList(from, activePage.url()), contract, limit).valid;

    const isForThis = async (): Promise<boolean> => {
      const now = await readRows(activePage, tier2.itemSelector);
      const isOld = [search?.rows, rowsBeforePress, beforeStep?.rows].some((rows) => rows != null && JSON.stringify(rows) === JSON.stringify(now));
      const used = JSON.stringify(tier2.steps);
      const asked = Object.entries(params).filter(([name, value]) => used.includes(`{{${name}`) && String(value).trim() !== "").map(([, value]) => String(value).trim().toLowerCase());
      return !isOld && (asked.length === 0 || Boolean(now?.some((row) => asked.some((word) => row.toLowerCase().includes(word)))));
    };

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
        // After a click the rows are there or something stopped it, which has to be told at once.
        const isJustOpened = tier2.steps.every((s) => s.action === "goto" || s.action === "waitForSelector");
        if (tier2.itemSelector) await bringInRows(activePage, tier2.itemSelector, isJustOpened ? 12 : 2);
        html = await drawnHtml(activePage);
        // One line that says something else can stand where the list will be. It goes by what is read and not by such words.
        const until = Math.min((rowsUntil ??= Date.now() + ROWS_SETTLE_MS), opts.deadlineAt ?? Infinity);
        const atFirst = html;
        while (asks && !held && !search?.held && !isAnswer(html) && asks.quietFor(ROWS_SETTLE_MS) < 1_500 && Date.now() < until) {
          throwIfAborted(opts.signal);
          await activePage.waitForTimeout(200);
          html = await drawnHtml(activePage);
        }
        // What came later is an answer only when it says so: it is not the list from before the search, and one of what was asked for stands in it.
        if (html !== atFirst && isAnswer(html) && !(await isForThis())) html = atFirst;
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
    throwIfPageBlocked();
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

    throwIfAborted(opts.signal);
    const domItems = readList(html, effectiveDocUrl);

    let downloads: DownloadedFile[];
    if (opts.stageDownloadsOnly) {
      downloads = stagedDownloads.map((s) => s.file);
      handOffStagedToCaller = true;
    } else {
      downloads = stagedDownloads.map((s) => s.commit());
      committedAllStaged = true;
    }

    const items = shows
      ? worked
        ? [worked]
        : []
      : domItems.length > 0
        ? domItems
        : downloads.length > 0
          ? downloads.map(toDownloadItem)
          : [];

    const axSnapshot =
      opts.captureAxSnapshot || (items.length === 0 && downloads.length === 0)
        ? await captureCompactAxTree(activePage).catch(() => undefined)
        : undefined;

    await captureIsolatedSession();
    const effectiveSessionRevision = capturedSessionRevision ?? observedSessionRevision;

    return {
      items,
      ...(downloads.length > 0 ? { downloads } : {}),
      ...(opts.stageDownloadsOnly && stagedDownloads.length > 0 ? { stagedDownloads } : {}),
      html,
      finalUrl,
      httpStatus: snapshotStatus,
      latencyMs: Math.round(performance.now() - start),
      browserMode,
      ...(rowsAtFirst > 0 && items.length === 0 ? { nothingMatched: true } : {}),
      ...(press ? { press } : {}),
      ...(verdict ? { verdict } : {}),
      ...(moved.length > 0 ? { moved } : {}),
      ...(pressedOn ? { pressedOn } : {}),
      ...(axSnapshot ? { axSnapshot } : {}),
      ...(effectiveSessionRevision !== undefined
        ? { sessionRevision: effectiveSessionRevision }
        : {}),
    };
  } catch (err) {
    // The step itself only fails with a generic network error; report the reason behind it.
    throwIfPageBlocked();
    const earlier = changedOnTheWay ?? changes?.asked[0];
    if (earlier && err instanceof Error) err.message = `${err.message.split("\n")[0]} Before that the page had already sent ${earlier}.`;
    throw err;
  } finally {
    watch?.stop();
    changes?.stop();
    if (!handOffStagedToCaller && !committedAllStaged) {
      for (const s of stagedDownloads) {
        s.abort();
      }
    }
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
    if (page && onNavDownload) {
      try {
        page.off("download", onNavDownload);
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
      await captureIsolatedSession();
      if (page) {
        await page.close().catch(() => {});
      }
      // The window is shared with whatever else runs now, so it is handed back and not closed.
      if (closeWindow) await closeWindow();
      else await isolatedContext?.close().catch(() => {});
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
    } else if (step.action === "download") {
      if (step.isSubmit === true) {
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
  /** Explicit output file path or directory for Tier-2 download steps. */
  saveTo?: string;
  /** Output directory for Tier-2 download steps. */
  downloadDir?: string;
  /** Optional allowlist of root directories that download output paths must stay strictly within. */
  allowedDownloadRoots?: string[];
  /** Maximum permitted download size in bytes (default 25 MiB, capped at 100 MiB). */
  maxDownloadBytes?: number;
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
  renderedDownloadUrls: Map<number, string>;
  renderedDownloadFilenames: Map<number, string>;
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
    } else if (step.action === "download") {
      if (step.urlTemplate) {
        for (const name of collectTemplateParamNames(step.urlTemplate)) bucket.add(name);
      }
      if (step.filenameTemplate) {
        for (const name of collectTemplateParamNames(step.filenameTemplate)) bucket.add(name);
      }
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
  const allowLocal = isLocalhostAllowedByEnv();
  const renderedGotoUrls = new Map<number, string>();
  const renderedStepValues = new Map<number, string>();
  const renderedDownloadUrls = new Map<number, string>();
  const renderedDownloadFilenames = new Map<number, string>();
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
    } else if (step.action === "download") {
      if (step.selector) {
        if (!isSafeCssSelector(step.selector.trim())) {
          return {
            ok: false,
            errorCode: "INVALID_SELECTOR",
            error: `Unsafe or overly complex download selector "${step.selector}".`,
          };
        }
        try {
          assertZeroPciDomStep({ action: "click", selector: step.selector });
        } catch (err) {
          return {
            ok: false,
            errorCode: "ZERO_PCI_BLOCKED",
            error: err instanceof Error ? err.message : String(err),
          };
        }
      }
      if (step.urlTemplate) {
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
        renderedDownloadUrls.set(idx, renderedUrl);
      }
      if (step.filenameTemplate) {
        renderedDownloadFilenames.set(
          idx,
          interpolateTemplate(step.filenameTemplate, resolvedParams, false),
        );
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
      renderedDownloadUrls,
      renderedDownloadFilenames,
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
    /^(?:ZERO_PCI_BLOCKED|LEDGER_PERSIST_FAILED|UNSAFE_GOTO_URL|SSRF_BLOCKED|INVALID_TARGET_FRAME|DRAFT_SUBMIT_BLOCKED|DOM_MUTATION_BLOCKED|DOM_TIMEOUT|WRITE_OUTCOME_UNCERTAIN|INVALID_DOWNLOAD_PATH|INVALID_DOWNLOAD_LIMIT|DOWNLOAD_TOO_LARGE|UNEXPECTED_CONTENT_TYPE|DOWNLOAD_FAILED|AUTH_REQUIRED|BOT_BLOCKED):/.test(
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
  blockStateChanges: boolean,
  onBlock: (reason: string) => void,
): Promise<{ dispose: () => Promise<void> }> {
  let disposed = false;
  /** Same rule as `installPageSsrfGuards({ blockStateChanges })`. */
  const isForbiddenStateChange = (
    describe: () => OutgoingBrowserRequest,
    isMainFrame: boolean,
  ): boolean => {
    if (!blockStateChanges) return false;
    const req = describe();
    if (!isStateChangingBrowserRequest(req)) return false;
    if (req.isDocument && isMainFrame) onBlock(mutationBlockedReason(req.url, req.method));
    return true;
  };
  let cdp: CDPSession | null = null;
  let routeHandler: ((route: import("playwright").Route) => Promise<void>) | null = null;

  // Prefer CDP Fetch domain (intercepts EVERY redirect hop inside Chrome without modifying window.open)
  try {
    const ctx = typeof page.context === "function" ? page.context() : null;
    if (ctx && typeof ctx.newCDPSession === "function") {
      cdp = await ctx.newCDPSession(page);
      const mainFrameId = await cdp
        .send("Target.getTargetInfo")
        .then((info) => info?.targetInfo?.targetId)
        .catch(() => undefined);
      if (!getEgressProxy(ctx)) {
        cdp.on("Network.responseReceived", (ev) => {
          if (disposed) return;
          const { url, remoteIPAddress, remotePort } = ev.response;
          const reason = privateRemoteAddressReason(url, remoteIPAddress, remotePort, allowLocal);
          if (reason) onBlock(reason);
        });
        await cdp.send("Network.enable", { maxTotalBufferSize: 1, maxResourceBufferSize: 1 });
      }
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
        const isMainFrame = !mainFrameId || ev.frameId === mainFrameId;
        try {
          if (isForbiddenStateChange(() => describePausedRequest(ev), isMainFrame)) {
            await cdp
              ?.send("Fetch.failRequest", {
                requestId: ev.requestId,
                errorReason: "BlockedByClient",
              })
              .catch(() => {});
            return;
          }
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
        if (
          isForbiddenStateChange(() => describeRoutedRequest(req), req.frame() === page.mainFrame())
        ) {
          await route.abort("blockedbyclient").catch(() => {});
          return;
        }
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
    saveTo?: string;
    downloadDir?: string;
    allowedDownloadRoots?: string[];
    maxDownloadBytes?: number;
    policyCheck?: (url: string, actionKind: "read" | "write") => void;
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
  const stagedInTabDownloads: StagedBinaryDownload[] = [];
  let committedInTabDownloads = false;
  const inTabUsedPaths = new Set<string>();
  const baseInTabDlOpts: BinaryDownloadOptions = {
    saveTo: opts.saveTo,
    downloadDir: opts.downloadDir,
    allowedDownloadRoots: opts.allowedDownloadRoots,
    maxDownloadBytes: opts.maxDownloadBytes,
    usedPaths: inTabUsedPaths,
  };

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
        const hdrs = typeof res.headers === "function" ? res.headers() : {};
        const cd = hdrs["content-disposition"] ?? hdrs["Content-Disposition"];
        // Attachment downloads and 204 responses never commit a document to mainFrame
        if (st === 204 || isAttachmentContentDisposition(cd)) {
          return;
        }
        if (st < 300 || st >= 400) {
          inTabNavState.navSeq++;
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
  const onInTabNavDownload = (dl: unknown) => {
    try {
      const dlObj = dl as { url?: () => string } | null;
      const dlUrl = normalizeInTabNavUrl(typeof dlObj?.url === "function" ? dlObj.url() : "");
      if (inTabNavState.pendingNav && (!dlUrl || inTabNavState.pendingNav.url === dlUrl)) {
        inTabNavState.pendingNav = null;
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
    page.on("download", onInTabNavDownload);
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
      !plan.isEffectiveWrite,
      (reason) => {
        // A fatal reason replaces an earlier harmless one, such as a blocked third-party iframe.
        if (!navBlockReason || (isFatalPageBlock(reason) && !isFatalPageBlock(navBlockReason))) {
          navBlockReason = reason;
        }
      },
    );
    const throwIfPageBlocked = () => {
      if (navBlockReason && isFatalPageBlock(navBlockReason)) throw new Error(navBlockReason);
    };

    const runSingleStep = async (step: DomStep, stepIndex: number): Promise<void> => {
      throwIfPageBlocked();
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
        case "download": {
          if (frameGuard) await frameGuard.verifyOrigin();
          const renderedUrl = plan.renderedDownloadUrls.get(stepIndex);
          const filenameHint = plan.renderedDownloadFilenames.get(stepIndex);
          const staged = await stageDownloadFromPlaywrightPage({
            page,
            target,
            url: renderedUrl,
            selector: step.selector,
            expectedContentTypes: step.expectedContentTypes,
            timeoutMs: Math.min(step.timeoutMs ?? 15_000, budget),
            deadlineAt: overallDeadline,
            allowLocalhost: plan.allowLocal,
            policyCheck: plan.isEffectiveWrite
              ? opts.policyCheck
              : readOnlyDownloadCheck(opts.policyCheck),
            actionKind: plan.isEffectiveWrite ? "write" : "read",
            checkSubmitRisk: !autoSubmit && Boolean(step.selector),
            onBeforeTransmit: () => {
              remoteRequestSent = true;
              if (autoSubmit && step.isSubmit) {
                notifyTransmit();
                writeDispatched = true;
              }
            },
            ...baseInTabDlOpts,
            ...(filenameHint ? { filenameHint } : {}),
          });
          stagedInTabDownloads.push(staged);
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
    const hasInTabDownloads = stagedInTabDownloads.length > 0;
    const shouldVerifyFinalDocument = autoSubmit || submitStepIndex < 0;
    const hasFieldsToExtract = Boolean(tier2.itemSelector) && Object.keys(tier2.fields ?? {}).length > 0;
    const mustVerifyWriteContract = Boolean(
      writeDispatched && plan.isEffectiveWrite && bp.outputContract && bp.outputContract.minItems > 0,
    );
    const shouldExtract =
      shouldVerifyFinalDocument && (hasFieldsToExtract || mustVerifyWriteContract || hasInTabDownloads);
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
      throwIfPageBlocked();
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

      if (items.length === 0 && hasInTabDownloads) {
        items = stagedInTabDownloads.map((s) => toDownloadItem(s.file));
      }

      const docFailure = hasInTabDownloads && !hasFieldsToExtract
        ? null
        : classifyHttpResponseFailure({
            status: finalStatus,
            finalUrl: finalDocUrl,
            body: finalHtml,
            contentType: finalContentType || "text/html",
            blockIndicators: bp.tier1_http?.blockIndicators ?? DEFAULT_BLOCK_INDICATORS,
            checkLoginAndGeo: true,
          });
      const httpStatusFailure = hasInTabDownloads && !hasFieldsToExtract
        ? null
        : finalStatus >= 400
          ? `HTTP ${finalStatus} error`
          : null;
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

      // Enforce full outputContract on dispatched writes & download-only recipes (NEVER silently drop requiredFields).
      if (shouldExtract && bp.outputContract && bp.outputContract.minItems > 0) {
        const declaredFields = new Set(Object.keys(tier2.fields ?? {}));
        const downloadReceiptFields = new Set([
          "title",
          "url",
          "savedPath",
          "filename",
          "contentType",
          "bytes",
          "sha256",
          "source",
        ]);
        const effectiveContract =
          isWriteVerify || (hasInTabDownloads && !hasFieldsToExtract)
            ? {
                ...bp.outputContract,
                requiredFields: isWriteVerify
                  ? bp.outputContract.requiredFields
                  : bp.outputContract.requiredFields.filter(
                      (f) => declaredFields.has(f) || downloadReceiptFields.has(f),
                    ),
              }
            : {
                ...bp.outputContract,
                requiredFields: bp.outputContract.requiredFields.filter((f) => declaredFields.has(f)),
              };
        const check = verifyOutput(items, effectiveContract, effectiveReadLimit, {
          preserveContractMinItems: isWriteVerify || (hasInTabDownloads && !hasFieldsToExtract),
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

    throwIfPageBlocked();
    // Commit all staged downloads atomically ONLY after all steps and outputContract checks passed!
    const committedDownloads = stagedInTabDownloads.map((s) => s.commit());
    committedInTabDownloads = true;

    if (items.length === 0 && committedDownloads.length > 0) {
      items = committedDownloads.map(toDownloadItem);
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
      ...(committedDownloads.length > 0 ? { downloads: committedDownloads } : {}),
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
          : rawMsg.startsWith(DOM_MUTATION_BLOCKED)
            ? DOM_MUTATION_BLOCKED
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
                    : rawMsg.includes("INVALID_DOWNLOAD_PATH")
                      ? "INVALID_DOWNLOAD_PATH"
                      : rawMsg.includes("INVALID_DOWNLOAD_LIMIT")
                        ? "INVALID_DOWNLOAD_LIMIT"
                        : rawMsg.includes("DOWNLOAD_TOO_LARGE")
                          ? "DOWNLOAD_TOO_LARGE"
                          : rawMsg.includes("UNEXPECTED_CONTENT_TYPE")
                            ? "UNEXPECTED_CONTENT_TYPE"
                            : rawMsg.includes("DOWNLOAD_FAILED")
                              ? "DOWNLOAD_FAILED"
                              : rawMsg.includes("AUTH_REQUIRED")
                                ? "AUTH_REQUIRED"
                                : rawMsg.includes("BOT_BLOCKED")
                                  ? "BOT_BLOCKED"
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
    if (!committedInTabDownloads) {
      for (const s of stagedInTabDownloads) {
        s.abort();
      }
    }
    if (typeof page.off === "function") {
      page.off("popup", onPopup);
      page.off("request", onInTabRequest);
      page.off("response", onInTabNavResponse);
      page.off("framenavigated", onInTabFrameNavigated);
      page.off("requestfailed", onInTabRequestFailed);
      page.off("download", onInTabNavDownload);
    }
    if (popupClosePromises.length > 0) {
      await Promise.allSettled(popupClosePromises);
    }
    if (networkGuard) {
      await networkGuard.dispose().catch(() => {});
    }
  }
}
