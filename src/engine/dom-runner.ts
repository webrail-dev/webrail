import fs from "node:fs";
import { chromium, type Browser, type BrowserContext } from "playwright";
import type { Tier2Dom } from "../schema/blueprint.js";
import { assertSafePublicUrl } from "./net-guard.js";
import {
  captureCompactAxTree,
  connectToLocalCdp,
  launchPersistentProfilePage,
  resolveConfiguredCdpUrl,
  type CompactAxSnapshot,
  type PersistentProfileConnection,
} from "./cdp-fallback.js";
import {
  extractFromHtml,
  interpolateTemplate,
  type ExtractedItem,
} from "./extractor.js";

let sharedBrowser: Browser | null = null;
let sharedBrowserLaunchPromise: Promise<Browser> | null = null;
let warmContext: BrowserContext | null = null;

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
  warmContext = null;
  const inContainer = fs.existsSync("/.dockerenv");
  const args = ["--disable-blink-features=AutomationControlled"];
  if (inContainer || process.env.WEBRAIL_CHROMIUM_NO_SANDBOX === "true") {
    args.push("--no-sandbox");
  }
  sharedBrowserLaunchPromise = launchChromiumWithFallback({
    headless: true,
    args,
  })
    .then((b) => {
      sharedBrowser = b;
      return b;
    })
    .finally(() => {
      sharedBrowserLaunchPromise = null;
    });
  return sharedBrowserLaunchPromise;
}

async function getWarmContext(): Promise<BrowserContext> {
  const browser = await getSharedBrowser();
  if (!warmContext) {
    warmContext = await browser.newContext({
      userAgent: CHROME_UA,
      viewport: { width: 1280, height: 800 },
      locale: "en-US",
    });
    await warmContext.route("**/*", (route) => {
      const type = route.request().resourceType();
      if (type === "image" || type === "font" || type === "media") {
        return route.abort();
      }
      return route.continue();
    });
  }
  return warmContext;
}

export async function closeSharedBrowser(): Promise<void> {
  if (warmContext) {
    await warmContext.close().catch(() => {});
    warmContext = null;
  }
  if (sharedBrowser) {
    await sharedBrowser.close().catch(() => {});
    sharedBrowser = null;
  }
}

export interface DomRunResult {
  items: ExtractedItem[];
  html: string;
  finalUrl: string;
  latencyMs: number;
  browserMode: "playwright" | "cdp" | "profile";
  axSnapshot?: CompactAxSnapshot;
}

export interface ExecuteTier2DomOptions {
  cdpUrl?: string;
  /** Opt-in to reuse the local `~/.webrail/chrome-profile` created by `webrail login` (headless). */
  useProfile?: boolean;
  captureAxSnapshot?: boolean;
  /**
   * Must be explicitly true (after write-policy verification) before executing mutating DOM steps
   * (`click`, `fill`, `press`) inside a logged-in `--cdp` Chrome or `--profile` session.
   */
  allowMutatingStepsInCdp?: boolean;
}

export async function executeTier2Dom(
  tier2: Tier2Dom,
  params: Record<string, string | number | boolean>,
  baseOrigin: string,
  limit?: number,
  opts: ExecuteTier2DomOptions = {},
): Promise<DomRunResult> {
  const start = performance.now();
  const cdpUrl = resolveConfiguredCdpUrl(opts.cdpUrl);
  const isAuthenticatedSession = Boolean(cdpUrl || opts.useProfile);
  let cdpConn: Awaited<ReturnType<typeof connectToLocalCdp>> | null = null;
  let profileConn: PersistentProfileConnection | null = null;
  let page: import("playwright").Page;
  let browserMode: "playwright" | "cdp" | "profile" = "playwright";

  if (cdpUrl) {
    cdpConn = await connectToLocalCdp(cdpUrl);
    page = cdpConn.page;
    browserMode = "cdp";
  } else if (opts.useProfile) {
    profileConn = await launchPersistentProfilePage({ headless: true, requireExisting: true });
    page = profileConn.page;
    browserMode = "profile";
  } else {
    const context = await getWarmContext();
    page = await context.newPage();
  }

  try {
    const hasMutatingStep = tier2.steps.some(
      (s) => s.action === "fill" || s.action === "click" || s.action === "press",
    );
    if (isAuthenticatedSession && hasMutatingStep && !opts.allowMutatingStepsInCdp) {
      throw new Error(
        "CDP_MUTATION_BLOCKED: Refused to run mutating DOM steps (click/fill/press) on a read blueprint inside a logged-in browser session. Mark actionKind='write' with write-policy confirmation or run without --cdp/--profile.",
      );
    }

    for (const step of tier2.steps) {
      switch (step.action) {
        case "goto": {
          const url = interpolateTemplate(step.urlTemplate, params, true);
          const allowLocal =
            process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
          await assertSafePublicUrl(url, { allowLocalhost: allowLocal });
          await page.goto(url, {
            waitUntil: step.waitUntil,
            timeout: 20000,
          });
          break;
        }
        case "waitForSelector": {
          await page
            .waitForSelector(step.selector, { timeout: step.timeoutMs })
            .catch(() => {});
          break;
        }
        case "fill": {
          const val = interpolateTemplate(step.valueTemplate, params, false);
          await page.fill(step.selector, val, { timeout: 8000 });
          break;
        }
        case "click": {
          await page.click(step.selector, { timeout: 8000 });
          break;
        }
        case "press": {
          await page.press(step.selector, step.key, { timeout: 8000 });
          break;
        }
        case "waitMs": {
          await page.waitForTimeout(step.ms);
          break;
        }
      }
    }

    const html = await page.content();
    const finalUrl = page.url();
    const origin = (() => {
      try {
        return new URL(finalUrl).origin;
      } catch {
        return baseOrigin;
      }
    })();

    const items = extractFromHtml(
      html,
      tier2.itemSelector,
      tier2.fallbackItemSelectors,
      tier2.fields,
      origin,
      limit,
      tier2.dedupeBy,
    );

    const axSnapshot =
      opts.captureAxSnapshot || items.length === 0
        ? await captureCompactAxTree(page).catch(() => undefined)
        : undefined;

    return {
      items,
      html,
      finalUrl,
      latencyMs: Math.round(performance.now() - start),
      browserMode,
      ...(axSnapshot ? { axSnapshot } : {}),
    };
  } finally {
    if (cdpConn) {
      await cdpConn.release();
    } else if (profileConn) {
      await profileConn.release();
    } else {
      await page.close().catch(() => {});
    }
  }
}
