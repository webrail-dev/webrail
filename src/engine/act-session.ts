import crypto from "node:crypto";
import type { Browser, BrowserContext, Page } from "playwright";
import { launchChromiumWithFallback } from "./dom-runner.js";
import {
  captureCompactAxTree,
  connectToLocalCdp,
  hasSavedChromeProfile,
  installPageSsrfGuards,
  launchPersistentProfilePage,
  resolveConfiguredCdpUrl,
  type CompactAxSnapshot,
  type LocalCdpConnection,
  type PersistentProfileConnection,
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

const ZERO_WIDTH_OR_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/g;

// Common Cyrillic (lower + upper) & Greek homoglyphs mapped to ASCII Latin before payment/Zero-PCI checks
const CONFUSABLE_MAP: Record<string, string> = {
  а: "a", е: "e", о: "o", р: "p", с: "c", х: "x", у: "y", і: "i", ѕ: "s", ј: "j",
  к: "k", м: "m", н: "h", т: "t", в: "b",
  А: "a", В: "b", Е: "e", К: "k", М: "m", Н: "h", О: "o", Р: "p", С: "c", Т: "t",
  У: "y", Х: "x", І: "i", Ѕ: "s", Ј: "j",
  Α: "a", Β: "b", Ε: "e", Η: "h", Ι: "i", Κ: "k", Μ: "m", Ν: "n", Ο: "o", Ρ: "p",
  Τ: "t", Χ: "x", Υ: "y",
  α: "a", ε: "e", ο: "o", ρ: "p", ι: "i", κ: "k", ν: "v", τ: "t", χ: "x",
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLE_MAP).join("")}]`, "g");

function normalizeForGuard(raw: string): string {
  const folded = raw
    .normalize("NFKC")
    .replace(ZERO_WIDTH_OR_BIDI_RE, "")
    .replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] ?? ch)
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();
  return folded;
}

const NON_PAYMENT_AUTH_CODE_RE =
  /(?:2fa|mfa|otp|totp|authenticator|sms[-_ ]?code|email[-_ ]?code|verification[-_ ]?code|login[-_ ]?code|one[-_ ]?time|backup[-_ ]?code)/i;

const PAYMENT_FIELD_RE =
  /(?:cc-number|cc-csc|cc-exp|cc[_-]?num|card[-_ ]?num|credit[-_ ]?card|debit[-_ ]?card|cardholder|cvv|cvc|csc|verification[-_ ]?value|security[-_ ]?code|\bpan\b|expir(?:ation|y)[-_ ]?(?:date|month|year)|카드\s*번호|보안\s*코드|유효\s*기간|카드\s*비밀번호|カード番号|セキュリティコード|有効期限|卡号|安全码|有效期|kartennummer|prüfziffer|ablaufdatum|numéro\s*de\s*carte|número\s*de\s*tarjeta|código\s*de\s*seguridad)/i;

const CHECKOUT_URL_RE =
  /(?:\/checkout|\/check-out|\/payment|\/payments|\/pay(?:\/|$|\?)|\/billing|\/order[-_]?confirm|\/purchase|\/subscribe|\/donate|\/cart\/checkout)/i;

const PAYMENT_IFRAME_HOST_RE =
  /(?:stripe\.com|paypal\.com|braintreegateway\.com|adyen\.com|square(?:up)?\.com|square\.site|klarna\.com|shop\.app|pay\.google\.com|apple\.com\/apple-pay|toss\.im|tosspayments\.com|iamport\.kr|inicis\.com|kakaopay\.com|checkout\.com|worldpay\.com|cybersource\.com|authorize\.net)/i;

const FINAL_PAYMENT_SUBMIT_RE =
  /(?:^(?:pay|purchase|buy|order|checkout|check\s*out|subscribe|donate|payer|kaufen|bezahlen|comprar|pagar|acquista|결제|구매|주문|支払う?|購入する?|注文する?|下单|付款|结算)$|\bpay\s*(?:now|with|by|for|using|via|online|order|total|invoice|balance|card|apple\s*pay|google\s*pay|paypal|usd|eur|gbp|krw|jpy|cad|aud|[$€£¥₩₹]|\d)|\b(?:place\s+(?:your\s+)?order|buy\s+(?:now|with|it\s+now|today)|order\s+now|express\s+checkout|purchase\s+now|confirm\s*(?:&|and|\+)?\s*(?:pay|purchase|order|payment|booking|subscription)|complete\s+(?:your\s+)?(?:purchase|order|payment|checkout|transaction|booking)|finish\s+(?:your\s+)?(?:purchase|order|payment|checkout)|finalize\s+(?:your\s+)?(?:purchase|order|payment|checkout)|submit\s+(?:your\s+)?(?:payment|order|purchase)|authorize\s+(?:payment|card|charge)|send\s+payment|donate(?:\s+now)?|subscribe(?:\s+now)?|charge\s+(?:card|my)|proceed\s+to\s+pay|make\s+payment|process\s+payment|confirm\s+checkout|payer\s+maintenant|passer\s+la\s+commande|confirmer\s+et\s+payer|valider\s+(?:la\s+commande|et\s+payer)|acheter\s+maintenant|jetzt\s+(?:kaufen|bezahlen|bestellen)|zahlungspflichtig\s+bestellen|kostenpflichtig\s+bestellen|bestellung\s+abschließen|comprar\s+ahora|pagar\s+ahora|realizar\s+pedido|finalizar\s+compra|confirmar\s+y\s+pagar|paga\s+ora|conferma\s+e\s+paga)\b|결제\s*(?:하기|진행|완료|확정)|구매\s*(?:하기|확정|완료)|주문\s*(?:하기|완료|확정)|바로\s*(?:구매|결제|주문)|송금\s*하기|후원\s*하기|注文\s*(?:する|を確定|を完了)|購入\s*(?:する|を確定|を完了)|支払\s*(?:う|いを確定|いを完了)|立即购买|立即下单|提交订单|确认支付|立即支付|去付款|去结算|确认下单)/i;

// Non-committing helper controls explicitly allowed on checkout/payment pages (ONLY when FINAL_PAYMENT_SUBMIT_RE does NOT match)
const BENIGN_NON_PAYMENT_RE =
  /^(?:purchase\s+history|order\s+history|payment\s+methods?|manage\s+payment(?:\s+methods?)?|billing\s+history|checkout\s+as\s+(?:a\s+)?guest|continue\s+as\s+(?:a\s+)?guest|guest\s+checkout|apply\s+(?:coupon|promo|discount|code|voucher)|add\s+(?:coupon|promo|discount|code|gift\s+card)|redeem(?:\s+code)?|remove|delete|edit|change(?:\s+address|\s+shipping|\s+payment)?|back|go\s+back|cancel|close|return\s+to\s+cart|view\s+cart|continue\s+shopping|show\s+(?:order\s+)?summary|hide\s+(?:order\s+)?summary|결제\s*수단\s*관리|결제\s*내역|구매\s*내역|주문\s*내역|쿠폰\s*적용|할인\s*적용|뒤로|취소|수정|삭제)$/i;

interface PaymentClickContext {
  label: string;
  labelParts?: string[];
  isActionControl?: boolean;
  isPaymentFormControl: boolean;
  isCheckoutSubmit: boolean;
  hasPaymentIframeOnPage: boolean;
  hasPaymentFieldOnPage?: boolean;
  onCheckoutUrl?: boolean;
  reasonHint?: string;
}

function isBlockedPaymentAction(ctx: PaymentClickContext): { blocked: boolean; reason?: string } {
  const rawParts = (ctx.labelParts && ctx.labelParts.length > 0 ? ctx.labelParts : [ctx.label])
    .map((p) => normalizeForGuard(p))
    .filter(Boolean);
  const normJoined = normalizeForGuard(ctx.label);
  const candidates = normJoined ? [normJoined, ...rawParts] : rawParts;

  // 1) Benign navigation / helper controls (e.g. "Purchase history", "Apply coupon", "Checkout as guest")
  //    ONLY allowed when NO piece matches a final payment-commit phrase!
  const matchedCommit = candidates.some((c) => FINAL_PAYMENT_SUBMIT_RE.test(c));
  const isBenignHelper =
    !matchedCommit &&
    candidates.length > 0 &&
    candidates.every((c) => BENIGN_NON_PAYMENT_RE.test(c));
  if (isBenignHelper) {
    return { blocked: false };
  }

  if (matchedCommit) {
    return { blocked: true, reason: `final payment button "${ctx.label.slice(0, 60)}"` };
  }
  if (ctx.isPaymentFormControl) {
    return {
      blocked: true,
      reason: ctx.reasonHint || `submit action inside payment form ("${ctx.label.slice(0, 60)}")`,
    };
  }
  if (ctx.isCheckoutSubmit) {
    return {
      blocked: true,
      reason: ctx.reasonHint || `submit button on checkout/payment page ("${ctx.label.slice(0, 60)}")`,
    };
  }
  // Structural fail-closed guard for out-of-form JS buttons/links on checkout or payment pages
  const isPaymentPage = Boolean(
    ctx.onCheckoutUrl || ctx.hasPaymentIframeOnPage || ctx.hasPaymentFieldOnPage,
  );
  if (isPaymentPage && ctx.isActionControl) {
    return {
      blocked: true,
      reason:
        ctx.reasonHint ||
        `action control "${ctx.label.slice(0, 60)}" on checkout/payment page`,
    };
  }
  return { blocked: false };
}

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
  tierUsed: "tier2_cdp" | "tier2_profile" | "tier2_playwright";
  page: Page;
  browser: Browser | null;
  context: BrowserContext | null;
  cdpConn: LocalCdpConnection | null;
  profileConn: PersistentProfileConnection | null;
  recorder: ReturnType<typeof createSessionRecorder>;
  popups: Set<Page>;
  disposeSsrfGuard: () => void;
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
  tierUsed?: "tier2_cdp" | "tier2_profile" | "tier2_playwright";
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
  tierUsed?: "tier2_cdp" | "tier2_profile" | "tier2_playwright";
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
      "Sorry, you have been blocked",
      "Attention Required! | Cloudflare",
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
    useProfile?: boolean;
    ephemeral?: boolean;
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

    const shouldUseProfile =
      !resolvedCdp &&
      opts.ephemeral !== true &&
      (opts.useProfile === true || (opts.useProfile !== false && hasSavedChromeProfile()));

    this.pendingOpens++;
    let cdpConn: LocalCdpConnection | null = null;
    let profileConn: PersistentProfileConnection | null = null;
    let browser: Browser | null = null;
    let context: BrowserContext | null = null;
    let page: Page;
    const tierUsed: "tier2_cdp" | "tier2_profile" | "tier2_playwright" = resolvedCdp
      ? "tier2_cdp"
      : shouldUseProfile
        ? "tier2_profile"
        : "tier2_playwright";
    // Authenticated browser sessions (--cdp or ~/.webrail/chrome-profile) ALWAYS default to private visibility
    const effectiveVisibility: "public" | "private" | undefined =
      tierUsed === "tier2_cdp" || tierUsed === "tier2_profile"
        ? "private"
        : opts.visibility;

    try {
      try {
        if (resolvedCdp) {
          cdpConn = await connectToLocalCdp(resolvedCdp);
          page = cdpConn.page;
        } else if (shouldUseProfile) {
          profileConn = await launchPersistentProfilePage({
            headless: opts.headless ?? true,
            requireExisting: true,
          });
          page = profileConn.page;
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
        visibility: effectiveVisibility,
        actionKind: opts.actionKind,
      });

      // Guard ALL http(s)/ws(s)/redirect/popup traffic on this dedicated tab against SSRF
      let navigationSsrfError: string | null = null;
      const popups = new Set<Page>();
      const ssrfGuard = await installPageSsrfGuards(page, {
        allowLocalhost: allowLocal,
        isolatedContext: !resolvedCdp,
        onNavigationBlock: (reason) => {
          if (!navigationSsrfError) navigationSsrfError = reason;
        },
        onPopup: (popup) => {
          popups.add(popup);
          popup.once("close", () => popups.delete(popup));
        },
      });

      try {
        await page.goto(opts.url, { waitUntil: "domcontentloaded", timeout: 20_000 });
        if (navigationSsrfError) {
          throw new Error(navigationSsrfError);
        }
        await page.waitForTimeout(450);
      } catch (err) {
        ssrfGuard.dispose();
        recorder.detach();
        for (const pop of popups) {
          await pop.close().catch(() => {});
        }
        popups.clear();
        if (cdpConn) await cdpConn.release();
        else if (profileConn) await profileConn.release();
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
        ssrfGuard.dispose();
        recorder.detach();
        for (const pop of popups) {
          await pop.close().catch(() => {});
        }
        popups.clear();
        if (cdpConn) await cdpConn.release();
        else if (profileConn) await profileConn.release();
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
        profileConn,
        recorder,
        popups,
        disposeSsrfGuard: ssrfGuard.dispose,
        visibility: effectiveVisibility,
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
          let fieldInfo: {
            meta: string;
            formSubmitLabel: string;
            formHasPaymentControls: boolean;
            pageHasPaymentIframe: boolean;
          };
          try {
            fieldInfo = await loc.evaluate((el, args) => {
              const payFieldRe = new RegExp(args.payFieldSrc, "i");
              const payIframeRe = new RegExp(args.payIframeSrc, "i");
              const readFieldMeta = (node: Element) => {
                const nid = node.getAttribute("id") || "";
                let lblTxt = "";
                if (nid) {
                  const lbl = document.querySelector(`label[for="${CSS.escape(nid)}"]`);
                  if (lbl) lblTxt = (lbl.textContent || "").replace(/\s+/g, " ").trim();
                }
                const wrapLabel = node.closest("label");
                const wrapTxt = wrapLabel ? (wrapLabel.textContent || "").replace(/\s+/g, " ").trim() : "";
                return [
                  node.getAttribute("autocomplete") || "",
                  node.getAttribute("name") || "",
                  nid,
                  lblTxt,
                  wrapTxt,
                  node.getAttribute("placeholder") || "",
                  node.getAttribute("aria-label") || "",
                ].join(" ");
              };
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
              let formHasPaymentControls = false;
              if (form) {
                const inputs = form.querySelectorAll("input, select, textarea");
                for (let i = 0; i < inputs.length; i++) {
                  if (payFieldRe.test(readFieldMeta(inputs[i]))) {
                    formHasPaymentControls = true;
                    break;
                  }
                }
                if (!formHasPaymentControls) {
                  const iframes = form.querySelectorAll("iframe");
                  for (let i = 0; i < iframes.length; i++) {
                    const src = (iframes[i].getAttribute("src") || "") + " " + (iframes[i].getAttribute("name") || "");
                    if (payIframeRe.test(src)) {
                      formHasPaymentControls = true;
                      break;
                    }
                  }
                }
              }
              let pageHasPaymentIframe = false;
              const allIframes = document.querySelectorAll("iframe");
              for (let i = 0; i < allIframes.length; i++) {
                const src = (allIframes[i].getAttribute("src") || "") + " " + (allIframes[i].getAttribute("name") || "");
                if (payIframeRe.test(src)) {
                  pageHasPaymentIframe = true;
                  break;
                }
              }
              return {
                meta: readFieldMeta(el),
                formSubmitLabel,
                formHasPaymentControls,
                pageHasPaymentIframe,
              };
            }, {
              payFieldSrc: PAYMENT_FIELD_RE.source,
              payIframeSrc: PAYMENT_IFRAME_HOST_RE.source,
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
          if (PAYMENT_FIELD_RE.test(normalizeForGuard(fieldInfo.meta))) {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "ZERO_PCI_BLOCKED",
              error:
                "ZERO_PCI_BLOCKED: Refused to fill a payment card / CVV input field. Hand off the checkout URL to the user.",
              checkoutHandoffUrl: page.url(),
            };
          }
          if (opts.submit) {
            const onCheckoutUrl = CHECKOUT_URL_RE.test(page.url());
            const payVerdict = isBlockedPaymentAction({
              label: fieldInfo.formSubmitLabel,
              isPaymentFormControl: fieldInfo.formHasPaymentControls,
              isCheckoutSubmit: onCheckoutUrl || fieldInfo.pageHasPaymentIframe,
              hasPaymentIframeOnPage: fieldInfo.pageHasPaymentIframe,
            });
            if (payVerdict.blocked) {
              return {
                ok: false,
                sessionId: session.id,
                errorCode: "PAYMENT_HANDOFF_REQUIRED",
                error: `Refused to auto-submit ${payVerdict.reason}. Hand off the live checkout URL to the user to complete payment safely.`,
                checkoutHandoffUrl: page.url(),
              };
            }
          }
          await loc.fill(text, { timeout: 8000 });
          if (opts.submit) {
            await loc.press("Enter", { timeout: 4000 });
          }
        } else if (opts.action === "click") {
          let clickCtx: PaymentClickContext;
          try {
            const evalData = await loc.evaluate((el, args) => {
              const payFieldRe = new RegExp(args.payFieldSrc, "i");
              const payIframeRe = new RegExp(args.payIframeSrc, "i");
              const readFieldMeta = (node: Element) => {
                const nid = node.getAttribute("id") || "";
                let lblTxt = "";
                if (nid) {
                  const lbl = document.querySelector(`label[for="${CSS.escape(nid)}"]`);
                  if (lbl) lblTxt = (lbl.textContent || "").replace(/\s+/g, " ").trim();
                }
                const wrapLabel = node.closest("label");
                const wrapTxt = wrapLabel ? (wrapLabel.textContent || "").replace(/\s+/g, " ").trim() : "";
                return [
                  node.getAttribute("autocomplete") || "",
                  node.getAttribute("name") || "",
                  nid,
                  lblTxt,
                  wrapTxt,
                  node.getAttribute("placeholder") || "",
                  node.getAttribute("aria-label") || "",
                ].join(" ");
              };
              const tag = el.tagName.toLowerCase();
              const inputType = (el.getAttribute("type") || "").toLowerCase();
              const role = (el.getAttribute("role") || "").toLowerCase();
              const form = el.closest("form");
              const inNavRegion = Boolean(el.closest("nav, header, footer")) && !form;
              const isActionControl =
                !inNavRegion &&
                (tag === "button" ||
                  (tag === "input" &&
                    (inputType === "submit" ||
                      inputType === "button" ||
                      inputType === "image" ||
                      inputType === "radio")) ||
                  role === "button" ||
                  role === "link" ||
                  role === "menuitem" ||
                  role === "tab" ||
                  role === "option" ||
                  role === "switch" ||
                  role === "radio" ||
                  tag === "a");
              const isSubmitButton =
                (tag === "button" && (!inputType || inputType === "submit")) ||
                (tag === "input" && (inputType === "submit" || inputType === "image"));

              const rawLabelParts = [
                el.getAttribute("aria-label") || "",
                el.getAttribute("title") || "",
                (el as HTMLElement).innerText || el.textContent || "",
                (el as HTMLInputElement).value || "",
              ]
                .map((s) => s.replace(/\s+/g, " ").trim())
                .filter(Boolean);
              const label = rawLabelParts.join(" ").trim();

              const nonPayAuthRe = new RegExp(args.nonPayAuthSrc, "i");
              const isPaymentInputMeta = (m: string) => payFieldRe.test(m) && !nonPayAuthRe.test(m);

              let formHasPayment = false;
              if (form) {
                const inputs = form.querySelectorAll("input, select, textarea");
                for (let i = 0; i < inputs.length; i++) {
                  if (isPaymentInputMeta(readFieldMeta(inputs[i]))) {
                    formHasPayment = true;
                    break;
                  }
                }
                if (!formHasPayment) {
                  const iframes = form.querySelectorAll("iframe");
                  for (let i = 0; i < iframes.length; i++) {
                    const src = (iframes[i].getAttribute("src") || "") + " " + (iframes[i].getAttribute("name") || "");
                    if (payIframeRe.test(src)) {
                      formHasPayment = true;
                      break;
                    }
                  }
                }
              }

              let pageHasPaymentField = formHasPayment;
              if (!pageHasPaymentField) {
                const allInputs = document.querySelectorAll("input, select, textarea");
                for (let i = 0; i < allInputs.length; i++) {
                  if (isPaymentInputMeta(readFieldMeta(allInputs[i]))) {
                    pageHasPaymentField = true;
                    break;
                  }
                }
              }

              let pageHasPaymentIframe = false;
              const allIframes = document.querySelectorAll("iframe");
              for (let i = 0; i < allIframes.length; i++) {
                const src = (allIframes[i].getAttribute("src") || "") + " " + (allIframes[i].getAttribute("name") || "");
                if (payIframeRe.test(src)) {
                  pageHasPaymentIframe = true;
                  break;
                }
              }

              return {
                label,
                labelParts: rawLabelParts,
                isActionControl,
                isSubmitButton,
                inForm: Boolean(form),
                formHasPayment,
                pageHasPaymentField,
                pageHasPaymentIframe,
              };
            }, {
              payFieldSrc: PAYMENT_FIELD_RE.source,
              payIframeSrc: PAYMENT_IFRAME_HOST_RE.source,
              nonPayAuthSrc: NON_PAYMENT_AUTH_CODE_RE.source,
            });
            const onCheckoutUrl = CHECKOUT_URL_RE.test(page.url());
            clickCtx = {
              label: evalData.label,
              labelParts: evalData.labelParts,
              isActionControl: evalData.isActionControl,
              isPaymentFormControl: evalData.formHasPayment && (evalData.isSubmitButton || evalData.isActionControl),
              isCheckoutSubmit:
                (onCheckoutUrl || evalData.pageHasPaymentIframe || evalData.pageHasPaymentField) &&
                (evalData.isSubmitButton || (evalData.inForm && evalData.isActionControl)),
              hasPaymentIframeOnPage: evalData.pageHasPaymentIframe,
              hasPaymentFieldOnPage: evalData.pageHasPaymentField,
              onCheckoutUrl,
            };
          } catch {
            // Fail closed: never click when button label or form context cannot be inspected for payment guard
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_GUARD_UNCERTAIN",
              error:
                "Could not verify clickable target label for payment handoff guard. Refresh snapshot or hand off URL to user.",
              checkoutHandoffUrl: page.url(),
            };
          }
          const payVerdict = isBlockedPaymentAction(clickCtx);
          if (payVerdict.blocked) {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_HANDOFF_REQUIRED",
              error: `Refused to auto-click ${payVerdict.reason}. Hand off the live checkout URL to the user to complete payment safely.`,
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
              const wrapLabel = el.closest("label");
              const wrapTxt = wrapLabel ? (wrapLabel.textContent || "").replace(/\s+/g, " ").trim() : "";
              return [
                el.getAttribute("autocomplete") || "",
                el.getAttribute("name") || "",
                id,
                labelText,
                wrapTxt,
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
          if (PAYMENT_FIELD_RE.test(normalizeForGuard(selectMeta))) {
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
          let pressCtx: PaymentClickContext;
          try {
            const evalData = await page.evaluate((args) => {
              const payFieldRe = new RegExp(args.payFieldSrc, "i");
              const payIframeRe = new RegExp(args.payIframeSrc, "i");
              const el = document.activeElement as HTMLElement | null;
              if (!el) {
                return {
                  label: "",
                  labelParts: [] as string[],
                  formHasPayment: false,
                  pageHasPaymentField: false,
                  inForm: false,
                  pageHasPaymentIframe: false,
                };
              }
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
              let formHasPayment = false;
              if (form) {
                const inputs = form.querySelectorAll("input, select, textarea");
                for (let i = 0; i < inputs.length; i++) {
                  const n = inputs[i];
                  const m = [
                    n.getAttribute("autocomplete") || "",
                    n.getAttribute("name") || "",
                    n.getAttribute("id") || "",
                    n.getAttribute("placeholder") || "",
                    n.getAttribute("aria-label") || "",
                  ].join(" ");
                  if (payFieldRe.test(m)) {
                    formHasPayment = true;
                    break;
                  }
                }
              }
              let pageHasPaymentIframe = false;
              const allIframes = document.querySelectorAll("iframe");
              for (let i = 0; i < allIframes.length; i++) {
                const src = (allIframes[i].getAttribute("src") || "") + " " + (allIframes[i].getAttribute("name") || "");
                if (payIframeRe.test(src)) {
                  pageHasPaymentIframe = true;
                  break;
                }
              }
              let pageHasPaymentField = formHasPayment;
              if (!pageHasPaymentField) {
                const allInputs = document.querySelectorAll("input, select, textarea");
                for (let i = 0; i < allInputs.length; i++) {
                  const n = allInputs[i];
                  const m = [
                    n.getAttribute("autocomplete") || "",
                    n.getAttribute("name") || "",
                    n.getAttribute("id") || "",
                    n.getAttribute("placeholder") || "",
                    n.getAttribute("aria-label") || "",
                  ].join(" ");
                  if (payFieldRe.test(m)) {
                    pageHasPaymentField = true;
                    break;
                  }
                }
              }
              const cleanParts = parts.map((s) => s.replace(/\s+/g, " ").trim()).filter(Boolean);
              return {
                label: cleanParts.join(" ").trim(),
                labelParts: cleanParts,
                formHasPayment,
                pageHasPaymentField,
                inForm: Boolean(form),
                pageHasPaymentIframe,
              };
            }, {
              payFieldSrc: PAYMENT_FIELD_RE.source,
              payIframeSrc: PAYMENT_IFRAME_HOST_RE.source,
            });
            const onCheckoutUrl = CHECKOUT_URL_RE.test(page.url());
            pressCtx = {
              label: evalData.label,
              labelParts: evalData.labelParts,
              isActionControl: true,
              isPaymentFormControl: evalData.formHasPayment,
              isCheckoutSubmit:
                (onCheckoutUrl || evalData.pageHasPaymentIframe || evalData.pageHasPaymentField) &&
                evalData.inForm,
              hasPaymentIframeOnPage: evalData.pageHasPaymentIframe,
              hasPaymentFieldOnPage: evalData.pageHasPaymentField,
              onCheckoutUrl,
            };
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
          const payVerdict = isBlockedPaymentAction(pressCtx);
          if (payVerdict.blocked) {
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "PAYMENT_HANDOFF_REQUIRED",
              error: `Refused to submit ${payVerdict.reason} via keyboard (${key}). Hand off the live checkout URL to the user to complete payment safely.`,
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
        const forcedVisibility =
          tierUsed === "tier2_cdp" || tierUsed === "tier2_profile"
            ? "private"
            : opts.visibility ?? session.visibility;
        compiled = await session.recorder.compileAndVerify({
          intent: cleanIntent,
          domain: opts.domain,
          actionKind: opts.actionKind ?? session.actionKind,
          visibility: forcedVisibility,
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
    session.disposeSsrfGuard();
    session.recorder.detach();
    for (const pop of session.popups) {
      await pop.close().catch(() => {});
    }
    session.popups.clear();
    if (session.cdpConn) {
      await session.cdpConn.release();
    } else if (session.profileConn) {
      await session.profileConn.release();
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
