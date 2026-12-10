import crypto from "node:crypto";
import type { Browser, BrowserContext, Page } from "playwright";
import { launchChromiumWithFallback } from "./dom-runner.js";
import {
  captureCompactAxTree,
  connectToLocalCdp,
  resolveConfiguredCdpUrl,
  type CompactAxSnapshot,
  type LocalCdpConnection,
} from "./cdp-fallback.js";
import { assertSafePublicUrl } from "./net-guard.js";
import { detectBlock } from "./extractor.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import {
  createSessionRecorder,
  type CompiledRecordingResult,
} from "../compiler/recorder.js";

const MAX_CONCURRENT_ACT_SESSIONS = 3;
const DEFAULT_IDLE_TIMEOUT_MS = 5 * 60 * 1000; // 5 minutes
const SAFE_REF_RE = /^e\d{1,3}$/;

const PAYMENT_FIELD_RE =
  /(?:cc-number|cc-csc|cc-exp|card[-_ ]?num|credit[-_ ]?card|cvv|cvc|security[-_ ]?code)/i;

const FINAL_PAYMENT_SUBMIT_RE =
  /(?:\b(?:place\s+(?:your\s+)?order|pay\s+now|pay\s+\$?\d|complete\s+(?:your\s+)?(?:purchase|order|payment)|confirm\s+(?:and\s+)?pay|confirm\s+(?:your\s+)?order|submit\s+(?:your\s+)?(?:payment|order)|authorize\s+payment|buy\s+now|pagar\s+ahora|realizar\s+pedido|jetzt\s+kaufen|kostenpflichtig\s+bestellen)\b|결제\s*하기|결제\s*완료|바로\s*결제|주문\s*하기|주문\s*완료|구매\s*하기|注文を確定|支払う|購入する)/i;

const ALLOWED_PRESS_KEYS = new Set([
  "Enter",
  "Tab",
  "Escape",
  "Space",
  "ArrowDown",
  "ArrowUp",
  "ArrowLeft",
  "ArrowRight",
  "Backspace",
]);

interface ActiveActSession {
  id: string;
  tierUsed: "tier2_cdp" | "tier2_playwright";
  page: Page;
  browser: Browser | null;
  context: BrowserContext | null;
  cdpConn: LocalCdpConnection | null;
  recorder: ReturnType<typeof createSessionRecorder>;
  visibility?: "public" | "private";
  actionKind?: "read" | "write";
  createdAt: number;
  lastUsedAt: number;
  idleTimer: NodeJS.Timeout;
  closed: boolean;
}

export interface ActOpenResult {
  ok: boolean;
  sessionId?: string;
  tierUsed?: "tier2_cdp" | "tier2_playwright";
  url?: string;
  title?: string;
  exchangesCaptured?: number;
  axSnapshot?: CompactAxSnapshot;
  errorCode?: string;
  error?: string;
  checkoutHandoffUrl?: string;
}

export interface ActStepResult {
  ok: boolean;
  sessionId: string;
  url?: string;
  title?: string;
  exchangesCaptured?: number;
  axSnapshot?: CompactAxSnapshot;
  message?: string;
  errorCode?: string;
  error?: string;
  checkoutHandoffUrl?: string;
}

export interface ActFinishResult {
  ok: boolean;
  sessionId: string;
  tierUsed?: "tier2_cdp" | "tier2_playwright";
  finalUrl?: string;
  finalTitle?: string;
  exchangesCaptured?: number;
  compiled?: CompiledRecordingResult;
  errorCode?: string;
  error?: string;
}

function allowLocalhostInEnv(): boolean {
  return process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
}

/**
 * Stateful, guarded interactive browser session manager powering `webrail_act`.
 * Enables 1st-run clicking/typing on SPAs & logged-in apps via loopback `--cdp` Chrome
 * (or Playwright) using ultra-compact `[e1]..[e80]` AX-Tree refs, while passively recording
 * network traffic so `finish` auto-compiles a 0.2s zero-eval blueprint for Run #2+.
 *
 * Security invariants:
 * - Zero arbitrary JS `eval` from user/agent inputs
 * - Strict SSRF guard (`assertSafePublicUrl`) on `open` AND post-action redirects
 * - Loopback-only CDP (`assertSafeLocalCdpUrl`), closes ONLY its own tab (never user Chrome)
 * - Zero-PCI hard block on credit card numbers & payment input fields
 * - Final payment submit clicks blocked -> returns live checkout handoff URL
 * - Respects bot/CAPTCHA walls without bypass
 */
export class ActSessionManager {
  private readonly sessions = new Map<string, ActiveActSession>();
  private pendingOpens = 0;
  private readonly idleTimeoutMs: number;

  constructor(opts: { idleTimeoutMs?: number } = {}) {
    this.idleTimeoutMs = opts.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
  }

  get activeCount(): number {
    return this.sessions.size;
  }

  private scheduleIdleClose(session: ActiveActSession): void {
    clearTimeout(session.idleTimer);
    session.idleTimer = setTimeout(() => {
      void this.close(session.id).catch(() => {});
    }, this.idleTimeoutMs);
    if (typeof session.idleTimer.unref === "function") {
      session.idleTimer.unref();
    }
  }

  private async checkPageSafety(
    page: Page,
    allowLocal: boolean,
  ): Promise<{ safe: true } | { safe: false; errorCode: string; error: string; url: string }> {
    const currentUrl = page.url();
    if (currentUrl && currentUrl !== "about:blank") {
      try {
        await assertSafePublicUrl(currentUrl, { allowLocalhost: allowLocal });
      } catch (err) {
        return {
          safe: false,
          errorCode: "SSRF_BLOCKED",
          error: err instanceof Error ? err.message : String(err),
          url: currentUrl,
        };
      }
    }
    const htmlHead = await page
      .evaluate(() => (document.title + "\n" + (document.body?.innerText || "").slice(0, 4000)))
      .catch(() => "");
    const blockReason = detectBlock(200, htmlHead, [
      "Just a moment...",
      "Checking your browser before accessing",
      "Verify you are human",
      "cf-challenge",
      "Enter the characters you see below",
    ]);
    if (blockReason) {
      return {
        safe: false,
        errorCode: "BLOCKED",
        error: `Target presented a human verification / anti-bot challenge (${blockReason}). webrail stops cleanly without bypassing challenges.`,
        url: currentUrl,
      };
    }
    return { safe: true };
  }

  async open(opts: {
    url: string;
    cdpUrl?: string;
    headless?: boolean;
    visibility?: "public" | "private";
    actionKind?: "read" | "write";
    maxNodes?: number;
    allowLocalhost?: boolean;
  }): Promise<ActOpenResult> {
    const allowLocal = opts.allowLocalhost ?? allowLocalhostInEnv();
    try {
      await assertSafePublicUrl(opts.url, { allowLocalhost: allowLocal });
    } catch (err) {
      return {
        ok: false,
        errorCode: "SSRF_BLOCKED",
        error: err instanceof Error ? err.message : String(err),
      };
    }

    if (this.sessions.size + this.pendingOpens >= MAX_CONCURRENT_ACT_SESSIONS) {
      return {
        ok: false,
        errorCode: "TOO_MANY_SESSIONS",
        error: `Maximum ${MAX_CONCURRENT_ACT_SESSIONS} concurrent interactive sessions active. Call finish or close on an existing session first.`,
      };
    }

    let resolvedCdp: string | undefined;
    try {
      resolvedCdp = resolveConfiguredCdpUrl(opts.cdpUrl);
    } catch (err) {
      return {
        ok: false,
        errorCode: "CDP_URL_UNSAFE",
        error: err instanceof Error ? err.message : String(err),
      };
    }

    this.pendingOpens++;
    let cdpConn: LocalCdpConnection | null = null;
    let browser: Browser | null = null;
    let context: BrowserContext | null = null;
    let page: Page;
    const tierUsed: "tier2_cdp" | "tier2_playwright" = resolvedCdp
      ? "tier2_cdp"
      : "tier2_playwright";

    try {
      try {
        if (resolvedCdp) {
          cdpConn = await connectToLocalCdp(resolvedCdp);
          page = cdpConn.page;
        } else {
          browser = await launchChromiumWithFallback({
            headless: opts.headless ?? true,
          });
          context = await browser.newContext({ viewport: { width: 1280, height: 860 } });
          page = await context.newPage();
        }
      } catch (err) {
        return {
          ok: false,
          errorCode: "BROWSER_LAUNCH_FAILED",
          error: err instanceof Error ? err.message : String(err),
        };
      }

      const recorder = createSessionRecorder(page, {
        intent: "__pending_act__",
        visibility: opts.visibility,
        actionKind: opts.actionKind,
      });

      // Guard ALL http(s) requests (navigation + subresources/fetch/XHR) on this dedicated tab against SSRF
      let navigationSsrfError: string | null = null;
      await page.route("**/*", async (route) => {
        const req = route.request();
        const reqUrl = req.url();
        if (reqUrl && /^https?:\/\//i.test(reqUrl)) {
          try {
            await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
          } catch (err) {
            if (req.isNavigationRequest()) {
              navigationSsrfError = err instanceof Error ? err.message : String(err);
            }
            await route.abort("blockedbyclient");
            return;
          }
        }
        await route.continue();
      });

      try {
        await page.goto(opts.url, { waitUntil: "domcontentloaded", timeout: 20_000 });
        if (navigationSsrfError) {
          throw new Error(navigationSsrfError);
        }
        await page.waitForTimeout(450);
      } catch (err) {
        recorder.detach();
        if (cdpConn) await cdpConn.release();
        else {
          await context?.close().catch(() => {});
          await browser?.close().catch(() => {});
        }
        return {
          ok: false,
          errorCode: navigationSsrfError ? "SSRF_BLOCKED" : "NAVIGATION_FAILED",
          error: navigationSsrfError ?? (err instanceof Error ? err.message : String(err)),
        };
      }

      const safety = await this.checkPageSafety(page, allowLocal);
      if (!safety.safe) {
        recorder.detach();
        if (cdpConn) await cdpConn.release();
        else {
          await context?.close().catch(() => {});
          await browser?.close().catch(() => {});
        }
        return {
          ok: false,
          errorCode: safety.errorCode,
          error: safety.error,
          url: safety.url,
        };
      }

      const sessionId = `act_${crypto.randomBytes(8).toString("hex")}`;
      const axSnapshot = await captureCompactAxTree(page, { maxNodes: opts.maxNodes ?? 80 });
      const now = Date.now();
      const session: ActiveActSession = {
        id: sessionId,
        tierUsed,
        page,
        browser,
        context,
        cdpConn,
        recorder,
        visibility: opts.visibility,
        actionKind: opts.actionKind,
        createdAt: now,
        lastUsedAt: now,
        idleTimer: setTimeout(() => {}, this.idleTimeoutMs),
        closed: false,
      };
      this.sessions.set(sessionId, session);
      this.scheduleIdleClose(session);

      return {
        ok: true,
        sessionId,
        tierUsed,
        url: axSnapshot.url,
        title: axSnapshot.title,
        exchangesCaptured: recorder.getExchanges().length,
        axSnapshot,
      };
    } finally {
      this.pendingOpens = Math.max(0, this.pendingOpens - 1);
    }
  }

  async step(opts: {
    sessionId: string;
    action: "click" | "type" | "select" | "press" | "scroll" | "snapshot";
    ref?: string;
    text?: string;
    value?: string;
    key?: string;
    submit?: boolean;
    direction?: "down" | "up";
    maxNodes?: number;
    allowLocalhost?: boolean;
  }): Promise<ActStepResult> {
    const session = this.sessions.get(opts.sessionId);
    if (!session || session.closed) {
      return {
        ok: false,
        sessionId: opts.sessionId,
        errorCode: "SESSION_NOT_FOUND",
        error: "Interactive session not found or already closed. Call open first.",
      };
    }
    session.lastUsedAt = Date.now();
    this.scheduleIdleClose(session);
    const allowLocal = opts.allowLocalhost ?? allowLocalhostInEnv();
    const { page, recorder } = session;

    try {
      if (opts.action === "click" || opts.action === "type" || opts.action === "select") {
        const ref = opts.ref?.trim() ?? "";
        if (!SAFE_REF_RE.test(ref)) {
          return {
            ok: false,
            sessionId: session.id,
            errorCode: "INVALID_REF",
            error: `Invalid element ref "${ref}". Pass a ref from the latest AX-Tree snapshot such as "e1".`,
          };
        }
        const loc = page.locator(`[data-wr-ref="${ref}"]`).first();
        const count = await loc.count();
        if (count === 0) {
          const freshSnap = await captureCompactAxTree(page, { maxNodes: opts.maxNodes ?? 80 });
          return {
            ok: false,
            sessionId: session.id,
            errorCode: "REF_STALE",
            error: `Element [${ref}] is no longer on the page. Use a ref from the refreshed AX-Tree snapshot.`,
            url: freshSnap.url,
            title: freshSnap.title,
            axSnapshot: freshSnap,
          };
        }

        if (opts.action === "type") {
          const text = opts.text ?? "";
          if (isLikelyPaymentCard(text)) {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "ZERO_PCI_BLOCKED",
              error:
                "ZERO_PCI_BLOCKED: Payment card numbers cannot be typed by webrail_act. Hand off the checkout URL to the user.",
              checkoutHandoffUrl: page.url(),
            };
          }
          let fieldInfo: { meta: string; formSubmitLabel: string };
          try {
            fieldInfo = await loc.evaluate((el) => {
              const id = el.getAttribute("id") || "";
              let labelText = "";
              if (id) {
                const lbl = document.querySelector(`label[for="${CSS.escape(id)}"]`);
                if (lbl) labelText = (lbl.textContent || "").replace(/\s+/g, " ").trim();
              }
              const form = el.closest("form");
              const submitEl = form?.querySelector(
                'button[type="submit"], button:not([type]), input[type="submit"]',
              ) as HTMLElement | null;
              const formSubmitLabel = submitEl
                ? [
                    submitEl.getAttribute("aria-label") || "",
                    submitEl.getAttribute("title") || "",
                    submitEl.innerText || submitEl.textContent || "",
                    (submitEl as HTMLInputElement).value || "",
                  ]
                    .join(" ")
                    .replace(/\s+/g, " ")
                    .trim()
                : "";
              return {
                meta: [
                  el.getAttribute("autocomplete") || "",
                  el.getAttribute("name") || "",
                  id,
                  labelText,
                  el.getAttribute("placeholder") || "",
                  el.getAttribute("aria-label") || "",
                ].join(" "),
                formSubmitLabel,
              };
            });
          } catch {
            // Fail closed: never type when payment/sensitivity metadata cannot be verified
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_GUARD_UNCERTAIN",
              error:
                "Could not verify target input field safety metadata. Refresh snapshot or hand off URL to user.",
              checkoutHandoffUrl: page.url(),
            };
          }
          if (PAYMENT_FIELD_RE.test(fieldInfo.meta)) {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "ZERO_PCI_BLOCKED",
              error:
                "ZERO_PCI_BLOCKED: Refused to fill a payment card / CVV input field. Hand off the checkout URL to the user.",
              checkoutHandoffUrl: page.url(),
            };
          }
          if (opts.submit && FINAL_PAYMENT_SUBMIT_RE.test(fieldInfo.formSubmitLabel)) {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_HANDOFF_REQUIRED",
              error: `Refused to auto-submit final payment form ("${fieldInfo.formSubmitLabel.slice(0, 60)}"). Hand off the live checkout URL to the user to complete payment safely.`,
              checkoutHandoffUrl: page.url(),
            };
          }
          await loc.fill(text, { timeout: 8000 });
          if (opts.submit) {
            await loc.press("Enter", { timeout: 4000 });
          }
        } else if (opts.action === "click") {
          let label: string;
          try {
            label = await loc.evaluate((el) =>
              [
                el.getAttribute("aria-label") || "",
                el.getAttribute("title") || "",
                (el as HTMLElement).innerText || el.textContent || "",
                (el as HTMLInputElement).value || "",
              ]
                .join(" ")
                .replace(/\s+/g, " ")
                .trim(),
            );
          } catch {
            // Fail closed: never click when button label cannot be inspected for payment guard
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_GUARD_UNCERTAIN",
              error:
                "Could not verify clickable target label for payment handoff guard. Refresh snapshot or hand off URL to user.",
              checkoutHandoffUrl: page.url(),
            };
          }
          if (FINAL_PAYMENT_SUBMIT_RE.test(label)) {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_HANDOFF_REQUIRED",
              error: `Refused to auto-click final payment button "${label.slice(0, 60)}". Hand off the live checkout URL to the user to complete payment safely.`,
              checkoutHandoffUrl: page.url(),
            };
          }
          await loc.click({ timeout: 8000 });
        } else if (opts.action === "select") {
          let selectMeta: string;
          try {
            selectMeta = await loc.evaluate((el) => {
              const id = el.getAttribute("id") || "";
              let labelText = "";
              if (id) {
                const lbl = document.querySelector(`label[for="${CSS.escape(id)}"]`);
                if (lbl) labelText = (lbl.textContent || "").replace(/\s+/g, " ").trim();
              }
              return [
                el.getAttribute("autocomplete") || "",
                el.getAttribute("name") || "",
                id,
                labelText,
                el.getAttribute("aria-label") || "",
              ].join(" ");
            });
          } catch {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_GUARD_UNCERTAIN",
              error:
                "Could not verify select control safety metadata. Refresh snapshot or hand off URL to user.",
              checkoutHandoffUrl: page.url(),
            };
          }
          if (PAYMENT_FIELD_RE.test(selectMeta)) {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "ZERO_PCI_BLOCKED",
              error:
                "ZERO_PCI_BLOCKED: Refused to modify a payment card / expiration select field. Hand off the checkout URL to the user.",
              checkoutHandoffUrl: page.url(),
            };
          }
          const val = opts.value ?? opts.text ?? "";
          await loc.selectOption(val, { timeout: 8000 });
        }
      } else if (opts.action === "press") {
        const key = opts.key?.trim() || "Enter";
        if (!ALLOWED_PRESS_KEYS.has(key)) {
          return {
            ok: false,
            sessionId: session.id,
            errorCode: "INVALID_KEY",
            error: `Key "${key}" is not allowed. Permitted keys: ${Array.from(ALLOWED_PRESS_KEYS).join(", ")}.`,
          };
        }
        if (key === "Enter" || key === "Space") {
          let activeLabel: string;
          try {
            activeLabel = await page.evaluate(() => {
              const el = document.activeElement as HTMLElement | null;
              if (!el) return "";
              const parts = [
                el.getAttribute("aria-label") || "",
                el.getAttribute("title") || "",
                el.innerText || el.textContent || "",
                (el as HTMLInputElement).value || "",
              ];
              const form = el.closest("form");
              const sub = form?.querySelector(
                'button[type="submit"], button:not([type]), input[type="submit"]',
              ) as HTMLElement | null;
              if (sub) {
                parts.push(
                  sub.getAttribute("aria-label") || "",
                  sub.getAttribute("title") || "",
                  sub.innerText || sub.textContent || "",
                  (sub as HTMLInputElement).value || "",
                );
              }
              return parts.join(" ").replace(/\s+/g, " ").trim();
            });
          } catch {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_GUARD_UNCERTAIN",
              error:
                "Could not verify active element before keyboard submission. Hand off checkout URL to user.",
              checkoutHandoffUrl: page.url(),
            };
          }
          if (FINAL_PAYMENT_SUBMIT_RE.test(activeLabel)) {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_HANDOFF_REQUIRED",
              error: `Refused to submit final payment via keyboard (${key}). Hand off the live checkout URL to the user to complete payment safely.`,
              checkoutHandoffUrl: page.url(),
            };
          }
        }
        await page.keyboard.press(key);
      } else if (opts.action === "scroll") {
        const delta = opts.direction === "up" ? -640 : 640;
        await page.mouse.wheel(0, delta);
      }

      if (opts.action !== "snapshot") {
        await page.waitForLoadState("networkidle", { timeout: 1500 }).catch(() => {});
        await page.waitForTimeout(250);
      }
      await recorder.flush();

      const safety = await this.checkPageSafety(page, allowLocal);
      if (!safety.safe) {
        if (safety.errorCode === "SSRF_BLOCKED") {
          await this.close(session.id);
        }
        return {
          ok: false,
          sessionId: session.id,
          errorCode: safety.errorCode,
          error: safety.error,
          url: safety.url,
        };
      }

      const axSnapshot = await captureCompactAxTree(page, { maxNodes: opts.maxNodes ?? 80 });
      return {
        ok: true,
        sessionId: session.id,
        url: axSnapshot.url,
        title: axSnapshot.title,
        exchangesCaptured: recorder.getExchanges().length,
        axSnapshot,
        message: `Executed ${opts.action}${opts.ref ? ` on [${opts.ref}]` : ""}. ${recorder.getExchanges().length} JSON exchange(s) recorded.`,
      };
    } catch (err) {
      return {
        ok: false,
        sessionId: session.id,
        errorCode: "STEP_FAILED",
        error: err instanceof Error ? err.message : String(err),
        url: page.url(),
      };
    }
  }

  async finish(opts: {
    sessionId: string;
    intent: string;
    domain?: string;
    actionKind?: "read" | "write";
    visibility?: "public" | "private";
    orgId?: string;
    skipCompile?: boolean;
  }): Promise<ActFinishResult> {
    const session = this.sessions.get(opts.sessionId);
    if (!session || session.closed) {
      return {
        ok: false,
        sessionId: opts.sessionId,
        errorCode: "SESSION_NOT_FOUND",
        error: "Interactive session not found or already closed.",
      };
    }

    const finalUrl = session.page.url();
    const finalTitle = await session.page.title().catch(() => "");
    const exchangesCaptured = session.recorder.getExchanges().length;
    const tierUsed = session.tierUsed;

    let compiled: CompiledRecordingResult | undefined;
    try {
      if (!opts.skipCompile) {
        const cleanIntent = opts.intent.trim() || "custom_action";
        compiled = await session.recorder.compileAndVerify({
          intent: cleanIntent,
          domain: opts.domain,
          actionKind: opts.actionKind ?? session.actionKind,
          visibility: opts.visibility ?? session.visibility,
          orgId: opts.orgId,
        });
        if (compiled) {
          compiled.tierUsed = tierUsed;
        }
      }
    } finally {
      await this.close(session.id);
    }

    return {
      ok: true,
      sessionId: opts.sessionId,
      tierUsed,
      finalUrl,
      finalTitle,
      exchangesCaptured,
      compiled,
    };
  }

  async close(sessionId: string): Promise<boolean> {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    this.sessions.delete(sessionId);
    if (session.closed) return true;
    session.closed = true;
    clearTimeout(session.idleTimer);
    session.recorder.detach();
    if (session.cdpConn) {
      await session.cdpConn.release();
    } else {
      await session.context?.close().catch(() => {});
      await session.browser?.close().catch(() => {});
    }
    return true;
  }

  async closeAll(): Promise<void> {
    const ids = Array.from(this.sessions.keys());
    await Promise.allSettled(ids.map((id) => this.close(id)));
  }
}
