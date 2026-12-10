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
import { createHumanHandoff, redactUrlForLog } from "./handoff-store.js";
import {
  createSessionRecorder,
  type CompiledRecordingResult,
} from "../compiler/recorder.js";

const MAX_CONCURRENT_ACT_SESSIONS = 3;
const MAX_BATCH_STEPS = 12;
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
  /(?:2fa|mfa|otp|totp|authenticator|sms[-_ ]?code|email[-_ ]?code|login[-_ ]?code|one[-_ ]?time|backup[-_ ]?code)/i;

const AFFIRMATIVE_2FA_PAGE_RE =
  /(?:2fa|two[- ]?factor|two[- ]?step|multi[- ]?factor|mfa|one[- ]?time(?:\s+(?:code|passcode|password))?|otp|totp|authenticator|sms[-_ ]?code|text[-_ ]?message[-_ ]?code|verify\s+your\s+(?:identity|account|login|sign[- ]?in|email|phone)|verification\s+code|sign[- ]?in\s+code|login\s+code|resend\s+code|2단계\s*인증|인증\s*코드|본인\s*확인)/i;

const PAGE_PAYMENT_CONTEXT_RE =
  /(?:credit\s+card|debit\s+card|saved\s+card|stored\s+card|card\s+on\s+file|card\s+ending\s+in|ending\s+in\s+\d{4}|\bvisa\b|\bmastercard\b|\bamex\b|american\s+express|billing\s+(?:address|details|info)|order\s+total|payment\s+(?:method|details|info)|checkout|charge\s+my\s+card|\bcvv\b|\bcvc\b|\bcsc\b|신용카드|체크카드|결제\s*수단|카드\s*결제)/i;

const COMMIT_ACTION_NAV_RE =
  /^(?:confirm|continue|complete|finish|proceed|submit|next|place|pay|order|buy|checkout|purchase|subscribe|donate|확인|계속|완료|진행|제출)\b/i;

const CARD_TERM_RE =
  /(?:^|[^a-z])(?:cvc|cvv|csc|cc[-_](?:num|number|csc|cvv|cvc|exp|name|type)|card[-_ ]?(?:number|num|no|holder|details?|info(?:rmation)?|code|pin|exp|expir|verification|security|csc|cvv|cvc)|name[-_ ]?on[-_ ]?card|credit[-_ ]?card|debit[-_ ]?card|payment[-_ ]?card|bank[-_ ]?card|stored[-_ ]?card|saved[-_ ]?card|pan|expir(?:ation|y)(?:[-_ ]?(?:date|month|year|mm|yy)|\s*\(?\s*mm\s*\/\s*yy\s*\)?))(?:$|[^a-z])|카드\s*(?:번호|비밀번호|유효|보안|정보)|カード番号|卡号/i;

// Strictly unambiguous payment card fields (always blocked regardless of page context)
const STRICT_PAYMENT_FIELD_RE =
  /(?:cc-number|cc-csc|cc-exp|cc[_-]?num|card[-_ ]?num|credit[-_ ]?card|debit[-_ ]?card|cardholder|name[-_ ]?on[-_ ]?card|card[-_ ]?(?:details?|info(?:rmation)?)|cvv|cvc|csc|verification[-_ ]?value|\bpan\b|expir(?:ation|y)(?:[-_ ]?(?:date|month|year)|(?:\s*\(?\s*mm\s*\/\s*yy\s*\)?))|카드\s*(?:번호|비밀번호|정보)|유효\s*기간|カード番号|有効期限|卡号|有效期|kartennummer|prüfziffer|ablaufdatum|numéro\s*de\s*carte|número\s*de\s*tarjeta)/i;

// Ambiguous "security code" fields: blocked as payment CVV whenever ANY payment/checkout signal
// or card term is present, while permitted on pure 2FA/login pages with zero payment signals.
const AMBIGUOUS_SECURITY_CODE_RE =
  /(?:security[-_ ]?code|보안\s*코드|セキュリティコード|安全码|código\s*de\s*seguridad)/i;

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

const NON_PAYMENT_CARD_PHRASE_RE =
  /\b(?:gift|loyalty|reward|rewards|member(?:ship)?|library|student|id|business|trello|flash|greeting|post|playing|trading|graphics|video|sd|sim|microsd)[-_ ]?card(?:[-_ ]?(?:number|num|no|code|pin|id|name))?\b/i;

const EXPLICIT_PAYMENT_CARD_RE =
  /\b(?:credit|debit|payment|bank|stored|saved)[-_ ]?card\b|\b(?:cvv|cvc|csc|cc-number|cc-csc|cc-exp|cardholder)\b/i;

const NON_PAYMENT_EXPIRY_RE =
  /\b(?:passport|license|licence|driver'?s?\s*license|id|visa|domain|cert(?:ificate)?|token|coupon|promo|offer|warranty|trial)\s+expir(?:y|ation)(?:\s+date)?\b/i;

const STANDALONE_CARD_LABEL_RE = /\bcard\b/i;

function isStrictOrPaymentCardMeta(norm: string): boolean {
  // Never exempt strings that explicitly reference payment/credit/debit cards (e.g. "Credit card or gift card number")
  if (EXPLICIT_PAYMENT_CARD_RE.test(norm)) return true;
  if (NON_PAYMENT_CARD_PHRASE_RE.test(norm) || NON_PAYMENT_EXPIRY_RE.test(norm)) return false;
  if (STRICT_PAYMENT_FIELD_RE.test(norm)) return true;
  return CARD_TERM_RE.test(norm);
}

const NON_PAYMENT_BOARD_CARD_RE =
  /\b(?:title|comment|description|note|rename|search|add|create|edit|move|archive)\b.*\bcard\b|\bcard\s+(?:name|title|description|comment)\b/i;

function classifyPaymentInput(
  rawMeta: string,
  ctx: {
    onCheckoutUrl: boolean;
    pageHasPaymentIframe: boolean;
    pageHasStrictCardField: boolean;
    pageHasPaymentContextText: boolean;
    pageHasAffirmative2fa: boolean;
  },
): boolean {
  const norm = normalizeForGuard(rawMeta);
  if (isStrictOrPaymentCardMeta(norm)) {
    return true;
  }
  if (
    STANDALONE_CARD_LABEL_RE.test(norm) &&
    !NON_PAYMENT_CARD_PHRASE_RE.test(norm) &&
    (ctx.onCheckoutUrl ||
      ((ctx.pageHasPaymentIframe || ctx.pageHasStrictCardField) && !NON_PAYMENT_BOARD_CARD_RE.test(norm)))
  ) {
    return true;
  }
  if (AMBIGUOUS_SECURITY_CODE_RE.test(norm)) {
    // Fail-closed by default: permit ambiguous "Security code" ONLY when there are ZERO
    // payment/checkout/card signals AND affirmative 2FA/login authentication evidence exists.
    const anyPaymentSignal =
      ctx.onCheckoutUrl ||
      ctx.pageHasPaymentIframe ||
      ctx.pageHasStrictCardField ||
      ctx.pageHasPaymentContextText;
    const hasAffirmative2fa =
      NON_PAYMENT_AUTH_CODE_RE.test(norm) || ctx.pageHasAffirmative2fa;
    return anyPaymentSignal || !hasAffirmative2fa;
  }
  return false;
}

function summarizePagePaymentContext(opts: {
  pageUrl: string;
  pageTextSample: string;
  allInputMetas: string[];
  formInputMetas: string[];
  formHasPaymentIframe: boolean;
  pageHasPaymentIframe: boolean;
}) {
  const onCheckoutUrl = CHECKOUT_URL_RE.test(opts.pageUrl);
  const normPageText = normalizeForGuard(opts.pageTextSample);
  let urlPath = "";
  try {
    urlPath = normalizeForGuard(new URL(opts.pageUrl).pathname);
  } catch {
    urlPath = "";
  }
  const pageHasPaymentContextText = PAGE_PAYMENT_CONTEXT_RE.test(normPageText);
  const pageHasAffirmative2fa =
    AFFIRMATIVE_2FA_PAGE_RE.test(normPageText) || AFFIRMATIVE_2FA_PAGE_RE.test(urlPath);
  const pageHasStrictCardField = opts.allInputMetas.some((m) =>
    isStrictOrPaymentCardMeta(normalizeForGuard(m)),
  );
  const baseCtx = {
    onCheckoutUrl,
    pageHasPaymentIframe: opts.pageHasPaymentIframe,
    pageHasStrictCardField,
    pageHasPaymentContextText,
    pageHasAffirmative2fa,
  };
  const formHasPayment =
    opts.formHasPaymentIframe ||
    opts.formInputMetas.some((m) => classifyPaymentInput(m, baseCtx));
  const pageHasPaymentField =
    formHasPayment ||
    pageHasStrictCardField ||
    opts.allInputMetas.some((m) => classifyPaymentInput(m, baseCtx));
  return {
    ...baseCtx,
    formHasPayment,
    pageHasPaymentField,
  };
}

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
  lastNavBlock: { code: "SSRF_BLOCKED" | "POPUP_BLOCKED"; reason: string } | null;
  opQueue: Promise<void>;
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
  humanActionRequired?: boolean;
  handoffId?: string;
  resumeCommand?: string;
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
  humanActionRequired?: boolean;
  handoffId?: string;
  resumeCommand?: string;
  /** True if the DOM action executed before a post-action safety or popup block occurred. */
  stepExecuted?: boolean;
}

export interface ActBatchStep {
  action: "click" | "type" | "select" | "press" | "scroll" | "wait";
  ref?: string;
  text?: string;
  value?: string;
  key?: string;
  submit?: boolean;
  direction?: "down" | "up";
  ms?: number;
}

export interface ActBatchResult extends ActStepResult {
  completedSteps: number;
  totalSteps: number;
  failedStepIndex?: number;
  postActionBlocked?: boolean;
  blockedAfterStepIndex?: number;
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

  private consumeLastNavBlock(
    session: ActiveActSession,
  ): { code: "SSRF_BLOCKED" | "POPUP_BLOCKED"; reason: string } | null {
    const cur = session.lastNavBlock;
    session.lastNavBlock = null;
    return cur;
  }

  private async withSessionLock<T>(
    session: ActiveActSession,
    fn: () => Promise<T>,
  ): Promise<T> {
    const prev = session.opQueue;
    let release!: () => void;
    session.opQueue = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private async checkPageSafety(
    page: Page,
    allowLocal: boolean,
    tierUsed: "tier2_cdp" | "tier2_profile" | "tier2_playwright" = "tier2_playwright",
  ): Promise<
    | { safe: true }
    | {
        safe: false;
        errorCode: string;
        error: string;
        url: string;
        humanActionRequired?: boolean;
        handoffId?: string;
        resumeCommand?: string;
      }
  > {
    const currentUrl = page.url();
    const safeReturnedUrl =
      currentUrl && currentUrl !== "about:blank" ? redactUrlForLog(currentUrl) : currentUrl;
    if (currentUrl && currentUrl !== "about:blank") {
      try {
        await assertSafePublicUrl(currentUrl, { allowLocalhost: allowLocal });
      } catch (err) {
        return {
          safe: false,
          errorCode: "SSRF_BLOCKED",
          error: err instanceof Error ? err.message : String(err),
          url: safeReturnedUrl,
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
      if (tierUsed === "tier2_cdp") {
        return {
          safe: false,
          errorCode: "BLOCKED",
          humanActionRequired: true,
          error: `Target presented a human verification / anti-bot challenge (${blockReason}). webrail stops cleanly without bypassing challenges. Complete verification directly in your open --cdp Chrome browser window (this session uses external Chrome, not ~/.webrail/chrome-profile), then retry.`,
          url: safeReturnedUrl,
        };
      }
      const isCi = process.env.CI === "true" || process.env.CI === "1";
      let handoffId: string | undefined;
      let resumeCommand: string | undefined;
      if (!isCi && currentUrl && /^https?:\/\//i.test(currentUrl)) {
        const rec = await createHumanHandoff({
          url: currentUrl,
          reason: blockReason,
          kind: "verification",
          allowLocalhost: allowLocal,
        }).catch(() => null);
        if (rec) {
          handoffId = rec.id;
          resumeCommand = `npx webrail resume ${rec.id}`;
        }
      }
      return {
        safe: false,
        errorCode: "BLOCKED",
        humanActionRequired: true,
        ...(handoffId ? { handoffId, resumeCommand } : {}),
        error: resumeCommand
          ? `Target presented a human verification / anti-bot challenge (${blockReason}). webrail stops cleanly without bypassing challenges. Complete verification in a visible browser via \`${resumeCommand}\`, then retry.`
          : `Target presented a human verification / anti-bot challenge (${blockReason}). webrail stops cleanly without bypassing challenges.`,
        url: safeReturnedUrl,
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
        const msg = err instanceof Error ? err.message : String(err);
        const errorCode = /PROFILE_NOT_FOUND/i.test(msg)
          ? "PROFILE_NOT_FOUND"
          : /PROFILE_IN_USE/i.test(msg)
            ? "PROFILE_IN_USE"
            : "BROWSER_LAUNCH_FAILED";
        return {
          ok: false,
          errorCode,
          error: msg,
        };
      }

      const recorder = createSessionRecorder(page, {
        intent: "__pending_act__",
        visibility: effectiveVisibility,
        actionKind: opts.actionKind,
      });

      // Guard ALL http(s)/ws(s)/redirect/popup traffic on this dedicated tab against SSRF
      let navigationSsrfError: string | null = null;
      const sessionHolder: { current: ActiveActSession | null } = { current: null };
      const popups = new Set<Page>();
      const ssrfGuard = await installPageSsrfGuards(page, {
        allowLocalhost: allowLocal,
        isolatedContext: !resolvedCdp,
        onNavigationBlock: (reason) => {
          if (!navigationSsrfError) navigationSsrfError = reason;
          if (sessionHolder.current && !sessionHolder.current.lastNavBlock) {
            sessionHolder.current.lastNavBlock = {
              code: reason.startsWith("POPUP_BLOCKED:") ? "POPUP_BLOCKED" : "SSRF_BLOCKED",
              reason,
            };
          }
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

      const safety = await this.checkPageSafety(page, allowLocal, tierUsed);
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
          ...(safety.humanActionRequired ? { humanActionRequired: true } : {}),
          ...(safety.handoffId ? { handoffId: safety.handoffId } : {}),
          ...(safety.resumeCommand ? { resumeCommand: safety.resumeCommand } : {}),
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
        lastNavBlock: null,
        opQueue: Promise.resolve(),
        visibility: effectiveVisibility,
        actionKind: opts.actionKind,
        createdAt: now,
        lastUsedAt: now,
        idleTimer: setTimeout(() => {}, this.idleTimeoutMs),
        closed: false,
      };
      sessionHolder.current = session;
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
    /** Internal: skip re-stamping `[data-wr-ref]` mid-batch so remaining batch refs stay valid. */
    skipSnapshot?: boolean;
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
    return this.withSessionLock(session, () => this.stepUnlocked(session, opts));
  }

  private async stepUnlocked(
    session: ActiveActSession,
    opts: {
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
      skipSnapshot?: boolean;
    },
  ): Promise<ActStepResult> {
    if (session.closed) {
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
    session.lastNavBlock = null;
    let domActionExecuted = false;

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
            formInputMetas: string[];
            allInputMetas: string[];
            formHasPaymentIframe: boolean;
            pageHasPaymentIframe: boolean;
            pageTextSample: string;
          };
          try {
            fieldInfo = await loc.evaluate((el, payIframeSrc) => {
              const payIframeRe = new RegExp(payIframeSrc, "i");
              const readFieldMeta = (node: Element) => {
                const nid = node.getAttribute("id") || "";
                let lblTxt = "";
                if (nid) {
                  const lbl = document.querySelector(`label[for="${CSS.escape(nid)}"]`);
                  if (lbl) lblTxt = (lbl.textContent || "").replace(/\s+/g, " ").trim();
                }
                const wrapLabel = node.closest("label");
                const wrapTxt = wrapLabel ? (wrapLabel.textContent || "").replace(/\s+/g, " ").trim() : "";
                const prevSib = node.previousElementSibling;
                const sibTxt =
                  !lblTxt && !wrapTxt && prevSib && prevSib.tagName === "LABEL" && !prevSib.getAttribute("for")
                    ? (prevSib.textContent || "").replace(/\s+/g, " ").trim()
                    : "";
                return [
                  node.getAttribute("autocomplete") || "",
                  node.getAttribute("name") || "",
                  nid,
                  lblTxt,
                  wrapTxt,
                  sibTxt,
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
              const allInputMetas = Array.from(
                document.querySelectorAll("input, select, textarea"),
              ).map(readFieldMeta);
              const formInputMetas = form
                ? Array.from(form.querySelectorAll("input, select, textarea")).map(readFieldMeta)
                : [];
              const hasPayIframe = (root: ParentNode) =>
                Array.from(root.querySelectorAll("iframe")).some((f) =>
                  payIframeRe.test((f.getAttribute("src") || "") + " " + (f.getAttribute("name") || "")),
                );
              const pageTextSample =
                (document.title || "") + " " + (document.body?.innerText || "").slice(0, 3000);
              return {
                meta: readFieldMeta(el),
                formSubmitLabel,
                formInputMetas,
                allInputMetas,
                formHasPaymentIframe: form ? hasPayIframe(form) : false,
                pageHasPaymentIframe: hasPayIframe(document),
                pageTextSample,
              };
            }, PAYMENT_IFRAME_HOST_RE.source);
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
          const pagePayCtx = summarizePagePaymentContext({
            pageUrl: page.url(),
            pageTextSample: fieldInfo.pageTextSample,
            allInputMetas: fieldInfo.allInputMetas,
            formInputMetas: fieldInfo.formInputMetas,
            formHasPaymentIframe: fieldInfo.formHasPaymentIframe,
            pageHasPaymentIframe: fieldInfo.pageHasPaymentIframe,
          });
          if (classifyPaymentInput(fieldInfo.meta, pagePayCtx)) {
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
            const payVerdict = isBlockedPaymentAction({
              label: fieldInfo.formSubmitLabel,
              isPaymentFormControl: pagePayCtx.formHasPayment,
              isCheckoutSubmit:
                pagePayCtx.onCheckoutUrl ||
                pagePayCtx.pageHasPaymentIframe ||
                pagePayCtx.pageHasPaymentField,
              hasPaymentIframeOnPage: pagePayCtx.pageHasPaymentIframe,
              hasPaymentFieldOnPage: pagePayCtx.pageHasPaymentField,
              onCheckoutUrl: pagePayCtx.onCheckoutUrl,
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
          domActionExecuted = true;
          if (opts.submit) {
            await loc.press("Enter", { timeout: 4000 });
          }
        } else if (opts.action === "click") {
          let clickCtx: PaymentClickContext;
          try {
            const evalData = await loc.evaluate((el, payIframeSrc) => {
              const payIframeRe = new RegExp(payIframeSrc, "i");
              const readFieldMeta = (node: Element) => {
                const nid = node.getAttribute("id") || "";
                let lblTxt = "";
                if (nid) {
                  const lbl = document.querySelector(`label[for="${CSS.escape(nid)}"]`);
                  if (lbl) lblTxt = (lbl.textContent || "").replace(/\s+/g, " ").trim();
                }
                const wrapLabel = node.closest("label");
                const wrapTxt = wrapLabel ? (wrapLabel.textContent || "").replace(/\s+/g, " ").trim() : "";
                const prevSib = node.previousElementSibling;
                const sibTxt =
                  !lblTxt && !wrapTxt && prevSib && prevSib.tagName === "LABEL" && !prevSib.getAttribute("for")
                    ? (prevSib.textContent || "").replace(/\s+/g, " ").trim()
                    : "";
                return [
                  node.getAttribute("autocomplete") || "",
                  node.getAttribute("name") || "",
                  nid,
                  lblTxt,
                  wrapTxt,
                  sibTxt,
                  node.getAttribute("placeholder") || "",
                  node.getAttribute("aria-label") || "",
                ].join(" ");
              };
              const tag = el.tagName.toLowerCase();
              const inputType = (el.getAttribute("type") || "").toLowerCase();
              const role = (el.getAttribute("role") || "").toLowerCase();
              const form = el.closest("form");
              const rawHref = tag === "a" ? (el.getAttribute("href") || "").trim() : "";
              // Only real links inside top-level <nav> or <header> (NEVER <footer>, forms, or dialogs)
              const inHeaderOrNav =
                tag === "a" &&
                role !== "button" &&
                Boolean(rawHref) &&
                !rawHref.startsWith("#") &&
                !/^javascript:/i.test(rawHref) &&
                !form &&
                !el.closest("[role='dialog'], dialog") &&
                Boolean(el.closest("nav, header"));
              const isActionTag =
                tag === "button" ||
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
                tag === "a";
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

              const allInputMetas = Array.from(
                document.querySelectorAll("input, select, textarea"),
              ).map(readFieldMeta);
              const formInputMetas = form
                ? Array.from(form.querySelectorAll("input, select, textarea")).map(readFieldMeta)
                : [];
              const hasPayIframe = (root: ParentNode) =>
                Array.from(root.querySelectorAll("iframe")).some((f) =>
                  payIframeRe.test((f.getAttribute("src") || "") + " " + (f.getAttribute("name") || "")),
                );
              const pageTextSample =
                (document.title || "") + " " + (document.body?.innerText || "").slice(0, 3000);

              return {
                label,
                labelParts: rawLabelParts,
                inHeaderOrNav,
                isActionTag,
                isSubmitButton,
                inForm: Boolean(form),
                formInputMetas,
                allInputMetas,
                formHasPaymentIframe: form ? hasPayIframe(form) : false,
                pageHasPaymentIframe: hasPayIframe(document),
                pageTextSample,
              };
            }, PAYMENT_IFRAME_HOST_RE.source);

            const pagePayCtx = summarizePagePaymentContext({
              pageUrl: page.url(),
              pageTextSample: evalData.pageTextSample,
              allInputMetas: evalData.allInputMetas,
              formInputMetas: evalData.formInputMetas,
              formHasPaymentIframe: evalData.formHasPaymentIframe,
              pageHasPaymentIframe: evalData.pageHasPaymentIframe,
            });
            const normLabel = normalizeForGuard(evalData.label);
            const isRealNavLink =
              evalData.inHeaderOrNav &&
              !COMMIT_ACTION_NAV_RE.test(normLabel) &&
              !evalData.labelParts.some((p) => COMMIT_ACTION_NAV_RE.test(normalizeForGuard(p)));
            const isActionControl = !isRealNavLink && evalData.isActionTag;

            clickCtx = {
              label: evalData.label,
              labelParts: evalData.labelParts,
              isActionControl,
              isPaymentFormControl: pagePayCtx.formHasPayment && (evalData.isSubmitButton || isActionControl),
              isCheckoutSubmit:
                (pagePayCtx.onCheckoutUrl ||
                  pagePayCtx.pageHasPaymentIframe ||
                  pagePayCtx.pageHasPaymentField) &&
                (evalData.isSubmitButton || (evalData.inForm && isActionControl)),
              hasPaymentIframeOnPage: pagePayCtx.pageHasPaymentIframe,
              hasPaymentFieldOnPage: pagePayCtx.pageHasPaymentField,
              onCheckoutUrl: pagePayCtx.onCheckoutUrl,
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
          domActionExecuted = true;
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
          domActionExecuted = true;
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
            const evalData = await page.evaluate((payIframeSrc) => {
              const payIframeRe = new RegExp(payIframeSrc, "i");
              const readFieldMeta = (node: Element) => {
                const nid = node.getAttribute("id") || "";
                let lblTxt = "";
                if (nid) {
                  const lbl = document.querySelector(`label[for="${CSS.escape(nid)}"]`);
                  if (lbl) lblTxt = (lbl.textContent || "").replace(/\s+/g, " ").trim();
                }
                const wrapLabel = node.closest("label");
                const wrapTxt = wrapLabel ? (wrapLabel.textContent || "").replace(/\s+/g, " ").trim() : "";
                const prevSib = node.previousElementSibling;
                const sibTxt =
                  !lblTxt && !wrapTxt && prevSib && prevSib.tagName === "LABEL" && !prevSib.getAttribute("for")
                    ? (prevSib.textContent || "").replace(/\s+/g, " ").trim()
                    : "";
                return [
                  node.getAttribute("autocomplete") || "",
                  node.getAttribute("name") || "",
                  nid,
                  lblTxt,
                  wrapTxt,
                  sibTxt,
                  node.getAttribute("placeholder") || "",
                  node.getAttribute("aria-label") || "",
                ].join(" ");
              };
              const el = document.activeElement as HTMLElement | null;
              const form = el?.closest("form") ?? null;
              const parts: string[] = [];
              if (el) {
                parts.push(
                  el.getAttribute("aria-label") || "",
                  el.getAttribute("title") || "",
                  el.innerText || el.textContent || "",
                  (el as HTMLInputElement).value || "",
                );
              }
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
              const allInputMetas = Array.from(
                document.querySelectorAll("input, select, textarea"),
              ).map(readFieldMeta);
              const formInputMetas = form
                ? Array.from(form.querySelectorAll("input, select, textarea")).map(readFieldMeta)
                : [];
              const hasPayIframe = (root: ParentNode) =>
                Array.from(root.querySelectorAll("iframe")).some((f) =>
                  payIframeRe.test((f.getAttribute("src") || "") + " " + (f.getAttribute("name") || "")),
                );
              const pageTextSample =
                (document.title || "") + " " + (document.body?.innerText || "").slice(0, 3000);
              const cleanParts = parts.map((s) => s.replace(/\s+/g, " ").trim()).filter(Boolean);
              return {
                label: cleanParts.join(" ").trim(),
                labelParts: cleanParts,
                inForm: Boolean(form),
                formInputMetas,
                allInputMetas,
                formHasPaymentIframe: form ? hasPayIframe(form) : false,
                pageHasPaymentIframe: hasPayIframe(document),
                pageTextSample,
              };
            }, PAYMENT_IFRAME_HOST_RE.source);

            const pagePayCtx = summarizePagePaymentContext({
              pageUrl: page.url(),
              pageTextSample: evalData.pageTextSample,
              allInputMetas: evalData.allInputMetas,
              formInputMetas: evalData.formInputMetas,
              formHasPaymentIframe: evalData.formHasPaymentIframe,
              pageHasPaymentIframe: evalData.pageHasPaymentIframe,
            });
            pressCtx = {
              label: evalData.label,
              labelParts: evalData.labelParts,
              isActionControl: true,
              isPaymentFormControl: pagePayCtx.formHasPayment,
              isCheckoutSubmit:
                (pagePayCtx.onCheckoutUrl ||
                  pagePayCtx.pageHasPaymentIframe ||
                  pagePayCtx.pageHasPaymentField) &&
                evalData.inForm,
              hasPaymentIframeOnPage: pagePayCtx.pageHasPaymentIframe,
              hasPaymentFieldOnPage: pagePayCtx.pageHasPaymentField,
              onCheckoutUrl: pagePayCtx.onCheckoutUrl,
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
        domActionExecuted = true;
      } else if (opts.action === "scroll") {
        const delta = opts.direction === "up" ? -640 : 640;
        await page.mouse.wheel(0, delta);
        domActionExecuted = true;
      }

      if (opts.action !== "snapshot") {
        await page.waitForLoadState("networkidle", { timeout: 1500 }).catch(() => {});
        await page.waitForTimeout(250);
      }
      await recorder.flush();

      const blockedNav = this.consumeLastNavBlock(session);
      if (blockedNav) {
        if (blockedNav.code === "SSRF_BLOCKED") {
          await this.close(session.id);
        }
        return {
          ok: false,
          sessionId: session.id,
          errorCode: blockedNav.code,
          error: blockedNav.reason,
          url: redactUrlForLog(page.url()),
          ...(domActionExecuted ? { stepExecuted: true } : {}),
        };
      }

      const safety = await this.checkPageSafety(page, allowLocal, session.tierUsed);
      if (!safety.safe) {
        // Release session (and ~/.webrail/chrome-profile lock) on SSRF block or non-CDP challenge
        // so `npx webrail resume <handoffId>` works immediately without hitting PROFILE_IN_USE.
        if (
          safety.errorCode === "SSRF_BLOCKED" ||
          (safety.errorCode === "BLOCKED" && session.tierUsed !== "tier2_cdp")
        ) {
          await this.close(session.id);
        }
        return {
          ok: false,
          sessionId: session.id,
          errorCode: safety.errorCode,
          error: safety.error,
          url: safety.url,
          ...(safety.humanActionRequired ? { humanActionRequired: true } : {}),
          ...(safety.handoffId ? { handoffId: safety.handoffId } : {}),
          ...(safety.resumeCommand ? { resumeCommand: safety.resumeCommand } : {}),
          ...(domActionExecuted ? { stepExecuted: true } : {}),
        };
      }

      if (opts.skipSnapshot) {
        return {
          ok: true,
          sessionId: session.id,
          url: redactUrlForLog(page.url()),
          exchangesCaptured: recorder.getExchanges().length,
          message: `Executed ${opts.action}${opts.ref ? ` on [${opts.ref}]` : ""}.`,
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
        url: redactUrlForLog(page.url()),
        ...(domActionExecuted ? { stepExecuted: true } : {}),
      };
    }
  }

  /**
   * Executes a declarative sequence of up to 12 guarded steps in ONE MCP/SDK round-trip
   * (zero arbitrary JS eval). Serialized per session via `opQueue` so concurrent calls
   * cannot restamp `[data-wr-ref]` mid-batch. Every step runs through Zero-PCI, structural
   * payment handoff, ref validation, SSRF, and CAPTCHA checks, failing closed on first block.
   */
  async batch(opts: {
    sessionId: string;
    steps: ActBatchStep[];
    maxNodes?: number;
    allowLocalhost?: boolean;
  }): Promise<ActBatchResult> {
    if (!Array.isArray(opts.steps) || opts.steps.length === 0 || opts.steps.length > MAX_BATCH_STEPS) {
      return {
        ok: false,
        sessionId: opts.sessionId,
        completedSteps: 0,
        totalSteps: Array.isArray(opts.steps) ? opts.steps.length : 0,
        errorCode: "INVALID_BATCH",
        error: `action='batch' requires 1 to ${MAX_BATCH_STEPS} declarative steps.`,
      };
    }
    // Validate all batch steps upfront BEFORE mutating any DOM state
    for (let i = 0; i < opts.steps.length; i++) {
      const s = opts.steps[i];
      if (!s || typeof s !== "object") {
        return {
          ok: false,
          sessionId: opts.sessionId,
          completedSteps: 0,
          totalSteps: opts.steps.length,
          failedStepIndex: i,
          errorCode: "INVALID_BATCH",
          error: `Batch step ${i} is missing or invalid.`,
        };
      }
      if (s.action === "type") {
        if (!SAFE_REF_RE.test(s.ref?.trim() ?? "")) {
          return {
            ok: false,
            sessionId: opts.sessionId,
            completedSteps: 0,
            totalSteps: opts.steps.length,
            failedStepIndex: i,
            errorCode: "INVALID_BATCH",
            error: `Batch step ${i} ('type') requires a valid ref (e.g. 'e1').`,
          };
        }
        if (typeof s.text !== "string") {
          return {
            ok: false,
            sessionId: opts.sessionId,
            completedSteps: 0,
            totalSteps: opts.steps.length,
            failedStepIndex: i,
            errorCode: "INVALID_BATCH",
            error: `Batch step ${i} ('type') requires a string 'text' parameter.`,
          };
        }
      } else if (s.action === "press") {
        if (typeof s.key !== "string" || !s.key.trim()) {
          return {
            ok: false,
            sessionId: opts.sessionId,
            completedSteps: 0,
            totalSteps: opts.steps.length,
            failedStepIndex: i,
            errorCode: "INVALID_BATCH",
            error: `Batch step ${i} ('press') requires an explicit non-empty 'key' parameter.`,
          };
        }
      } else if (s.action === "click") {
        if (!SAFE_REF_RE.test(s.ref?.trim() ?? "")) {
          return {
            ok: false,
            sessionId: opts.sessionId,
            completedSteps: 0,
            totalSteps: opts.steps.length,
            failedStepIndex: i,
            errorCode: "INVALID_BATCH",
            error: `Batch step ${i} ('click') requires a valid ref (e.g. 'e1').`,
          };
        }
      } else if (s.action === "select") {
        if (!SAFE_REF_RE.test(s.ref?.trim() ?? "")) {
          return {
            ok: false,
            sessionId: opts.sessionId,
            completedSteps: 0,
            totalSteps: opts.steps.length,
            failedStepIndex: i,
            errorCode: "INVALID_BATCH",
            error: `Batch step ${i} ('select') requires a valid ref (e.g. 'e1').`,
          };
        }
        if (typeof s.value !== "string" && typeof s.text !== "string") {
          return {
            ok: false,
            sessionId: opts.sessionId,
            completedSteps: 0,
            totalSteps: opts.steps.length,
            failedStepIndex: i,
            errorCode: "INVALID_BATCH",
            error: `Batch step ${i} ('select') requires a string 'value' or 'text' parameter.`,
          };
        }
      } else if (s.action !== "scroll" && s.action !== "wait") {
        return {
          ok: false,
          sessionId: opts.sessionId,
          completedSteps: 0,
          totalSteps: opts.steps.length,
          failedStepIndex: i,
          errorCode: "INVALID_BATCH",
          error: `Batch step ${i} has unsupported action "${String((s as { action?: unknown }).action)}".`,
        };
      }
    }

    const session = this.sessions.get(opts.sessionId);
    if (!session || session.closed) {
      return {
        ok: false,
        sessionId: opts.sessionId,
        completedSteps: 0,
        totalSteps: opts.steps.length,
        errorCode: "SESSION_NOT_FOUND",
        error: "Interactive session not found or already closed. Call open first.",
      };
    }

    return this.withSessionLock(session, async () => {
      if (session.closed) {
        return {
          ok: false,
          sessionId: opts.sessionId,
          completedSteps: 0,
          totalSteps: opts.steps.length,
          errorCode: "SESSION_NOT_FOUND",
          error: "Interactive session not found or already closed. Call open first.",
        };
      }
      const allowLocal = opts.allowLocalhost ?? allowLocalhostInEnv();
      let completed = 0;

      for (let idx = 0; idx < opts.steps.length; idx++) {
        const s = opts.steps[idx]!;
        if (s.action === "wait") {
          session.lastNavBlock = null;
          const ms = Math.max(50, Math.min(Number(s.ms ?? 300) || 300, 3000));
          try {
            await session.page.waitForTimeout(ms);
            await session.recorder.flush();
          } catch (err) {
            return {
              ok: false,
              sessionId: session.id,
              completedSteps: completed,
              totalSteps: opts.steps.length,
              failedStepIndex: idx,
              errorCode: "STEP_FAILED",
              error: err instanceof Error ? err.message : String(err),
            };
          }
          const blockedNav = this.consumeLastNavBlock(session);
          if (blockedNav) {
            if (blockedNav.code === "SSRF_BLOCKED") {
              await this.close(session.id);
            }
            return {
              ok: false,
              sessionId: session.id,
              completedSteps: completed + 1,
              totalSteps: opts.steps.length,
              postActionBlocked: true,
              blockedAfterStepIndex: idx,
              errorCode: blockedNav.code,
              error: blockedNav.reason,
              url: redactUrlForLog(session.page.url()),
            };
          }
          const safety = await this.checkPageSafety(session.page, allowLocal, session.tierUsed);
          if (!safety.safe) {
            if (
              safety.errorCode === "SSRF_BLOCKED" ||
              (safety.errorCode === "BLOCKED" && session.tierUsed !== "tier2_cdp")
            ) {
              await this.close(session.id);
            }
            return {
              ok: false,
              sessionId: session.id,
              completedSteps: completed + 1,
              totalSteps: opts.steps.length,
              postActionBlocked: true,
              blockedAfterStepIndex: idx,
              errorCode: safety.errorCode,
              error: safety.error,
              url: safety.url,
              ...(safety.humanActionRequired ? { humanActionRequired: true } : {}),
              ...(safety.handoffId ? { handoffId: safety.handoffId } : {}),
              ...(safety.resumeCommand ? { resumeCommand: safety.resumeCommand } : {}),
            };
          }
          completed++;
          continue;
        }

        const res = await this.stepUnlocked(session, {
          sessionId: opts.sessionId,
          action: s.action,
          ref: s.ref,
          text: s.text,
          value: s.value,
          key: s.key,
          submit: s.submit,
          direction: s.direction,
          maxNodes: opts.maxNodes,
          allowLocalhost: opts.allowLocalhost,
          skipSnapshot: true,
        });
        if (!res.ok) {
          // Do NOT double-snapshot if stepUnlocked already returned a fresh axSnapshot (e.g. REF_STALE)
          const snap =
            !res.axSnapshot && !session.closed
              ? await captureCompactAxTree(session.page, { maxNodes: opts.maxNodes ?? 80 }).catch(
                  () => undefined,
                )
              : undefined;
          if (res.stepExecuted) {
            // The DOM action at step `idx` ALREADY ran before a post-action challenge/block fired.
            // Count it in completedSteps and warn caller not to blindly repeat step `idx`.
            return {
              ...res,
              error: `${res.error ?? "Post-action block"} (Step ${idx} already executed before this block; do not blindly repeat mutating steps.)`,
              ...(snap ? { axSnapshot: snap } : {}),
              completedSteps: completed + 1,
              totalSteps: opts.steps.length,
              postActionBlocked: true,
              blockedAfterStepIndex: idx,
            };
          }
          return {
            ...res,
            ...(snap ? { axSnapshot: snap } : {}),
            completedSteps: completed,
            totalSteps: opts.steps.length,
            failedStepIndex: idx,
          };
        }
        completed++;
      }

      const axSnapshot = await captureCompactAxTree(session.page, { maxNodes: opts.maxNodes ?? 80 });
      return {
        ok: true,
        sessionId: session.id,
        completedSteps: completed,
        totalSteps: opts.steps.length,
        url: axSnapshot.url,
        title: axSnapshot.title,
        exchangesCaptured: session.recorder.getExchanges().length,
        axSnapshot,
        message: `Executed batch of ${completed}/${opts.steps.length} guarded steps in 1 round-trip. ${session.recorder.getExchanges().length} JSON exchange(s) recorded.`,
      };
    });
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

    return this.withSessionLock(session, async () => {
      if (session.closed) {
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
    });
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
