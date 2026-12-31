import { WEBRAIL } from "../config/own-command.js";
import { carriedBy } from "../box/right-record.js";
import crypto from "node:crypto";
import type {
  Browser,
  BrowserContext,
  ElementHandle,
  Frame,
  JSHandle,
  CDPSession,
  Locator,
  Page,
  Request as PwRequest,
  Response as PwResponse,
} from "playwright";
import { canOpenWindow, findOwnChrome, opensWindowByItself, waitForPerson, type OpenedWindow } from "./browser-window.js";
import { asksForPayment, openPayWindow, watchPayment, type PayResult, type PayWindow } from "./pay-window.js";
import { launchChromiumWithFallback } from "./dom-runner.js";
import { COUNTER_HOST_RE } from "./press-watch.js";
import { HELD_ELEMENTS, heldAt, SAFE_REF_RE, type HeldElements } from "./held-elements.js";
import { fileToAttach } from "./attach-file.js";
import { stripInvisibleText } from "./text-sanitize.js";
import { boxOf, describeControl, isInBox, noteTyped, numbersBeside, pressControl, pressKey } from "./named-control.js";
import {
  captureCompactAxTree,
  connectToLocalCdp,
  hasSavedChromeProfile,
  installPageSsrfGuards,
  resolveConfiguredCdpUrl,
  type CompactAxSnapshot,
  type LocalCdpConnection,
  type PersistentProfileConnection,
  PAYMENT_IFRAME_HOST_RE,
} from "./cdp-fallback.js";
import { trackPageActivity, type PageActivity } from "./page-settle.js";
import { assertSafePublicUrl, hasRawUrlUserinfo, isLocalhostAllowedByEnv } from "./net-guard.js";
import { isProfileDomain, profileDomainRefusal } from "./profile-domains.js";
import { isSameSiteHost } from "./public-suffix.js";
import { openSavedBrowser } from "./session-browser.js";
import {
  isEffectiveWriteBlueprint,
  isOfflineMode,
  isStateChangingGetUrl,
  isStrictReadOnlyLookupPost,
  isWriteIntentName,
} from "./safety-policy.js";
import { letsNoBrowserIn, noteNoBrowser } from "./door-memory.js";
import { classifyHttpResponseFailure, detectBlock } from "./extractor.js";
import {
  computeWriteRequestFingerprint,
  type ExecutionLedger,
  type WritePolicyConfig,
  type WriteReservation,
} from "./write-guard.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import { askedAlready, createHumanHandoff, noteTold, redactUrlForLog } from "./handoff-store.js";
import {
  createSessionRecorder,
  withSignIn,
  wordsAt,
  hasSessionAuthCookie,
  hasSessionSetCookie,
  type CompiledRecordingResult,
  type RecordedExchange,
} from "../compiler/recorder.js";
import {
  detectPlaintextSecretOrCard,
  isPaymentCardText,
  isPaymentPciParamKey,
  isSafeCssSelector,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  type Blueprint,
} from "../schema/blueprint.js";
import type { BlueprintRegistry } from "../registry/store.js";
import type { LlmTransportFn } from "../compiler/llm-synthesizer.js";
import { tidyExample, type Given, type Another, type Where } from "../compiler/from-example.js";
import { ANSWERS_PLAINLY, waitForExample } from "../compiler/page-words.js";
import { lookThrough } from "../compiler/screen-list.js";

const MAX_CONCURRENT_ACT_SESSIONS = 3;
const MAX_BATCH_STEPS = 12;
const DEFAULT_IDLE_TIMEOUT_MS = 5 * 60 * 1000; // 5 minutes

const ZERO_WIDTH_OR_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/g;

// Common Cyrillic (lower + upper) & Greek homoglyphs mapped to ASCII Latin before payment/Zero-PCI checks
const CONFUSABLE_MAP: Record<string, string> = {
  \u0430: "a", \u0435: "e", \u043E: "o", \u0440: "p", \u0441: "c", \u0445: "x", \u0443: "y", \u0456: "i", \u0455: "s", \u0458: "j",
  \u043A: "k", \u043C: "m", \u043D: "h", \u0442: "t", \u0432: "b",
  \u0410: "a", \u0412: "b", \u0415: "e", \u041A: "k", \u041C: "m", \u041D: "h", \u041E: "o", \u0420: "p", \u0421: "c", \u0422: "t",
  \u0423: "y", \u0425: "x", \u0406: "i", \u0405: "s", \u0408: "j",
  \u0391: "a", \u0392: "b", \u0395: "e", \u0397: "h", \u0399: "i", \u039A: "k", \u039C: "m", \u039D: "n", \u039F: "o", \u03A1: "p",
  \u03A4: "t", \u03A7: "x", \u03A5: "y",
  \u03B1: "a", \u03B5: "e", \u03BF: "o", \u03C1: "p", \u03B9: "i", \u03BA: "k", \u03BD: "v", \u03C4: "t", \u03C7: "x",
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
  /(?:2fa|two[- ]?factor|two[- ]?step|multi[- ]?factor|mfa|one[- ]?time(?:\s+(?:code|passcode|password))?|otp|totp|authenticator|sms[-_ ]?code|text[-_ ]?message[-_ ]?code|verify\s+your\s+(?:identity|account|login|sign[- ]?in|email|phone)|verification\s+code|sign[- ]?in\s+code|login\s+code|resend\s+code|2\uB2E8\uACC4\s*\uC778\uC99D|\uC778\uC99D\s*\uCF54\uB4DC|\uBCF8\uC778\s*\uD655\uC778)/i;

const PAGE_PAYMENT_CONTEXT_RE =
  /(?:credit\s+card|debit\s+card|saved\s+card|stored\s+card|card\s+on\s+file|card\s+ending\s+in|ending\s+in\s+\d{4}|\bvisa\b|\bmastercard\b|\bamex\b|american\s+express|billing\s+(?:address|details|info)|order\s+total|payment\s+(?:method|details|info)|checkout|charge\s+my\s+card|\bcvv\b|\bcvc\b|\bcsc\b|\uC2E0\uC6A9\uCE74\uB4DC|\uCCB4\uD06C\uCE74\uB4DC|\uACB0\uC81C\s*\uC218\uB2E8|\uCE74\uB4DC\s*\uACB0\uC81C)/i;

const COMMIT_ACTION_NAV_RE =
  /^(?:confirm|continue|complete|finish|proceed|submit|next|place|pay|order|buy|checkout|purchase|subscribe|donate|\uD655\uC778|\uACC4\uC18D|\uC644\uB8CC|\uC9C4\uD589|\uC81C\uCD9C)\b/i;

const CARD_TERM_RE =
  /(?:^|[^a-z])(?:cvc|cvv|csc|cc[-_](?:num|number|csc|cvv|cvc|exp|name|type)|card[-_ ]?(?:number|num|no|holder|details?|info(?:rmation)?|code|pin|exp|expir|verification|security|csc|cvv|cvc)|name[-_ ]?on[-_ ]?card|credit[-_ ]?card|debit[-_ ]?card|payment[-_ ]?card|bank[-_ ]?card|stored[-_ ]?card|saved[-_ ]?card|pan|expir(?:ation|y)(?:[-_ ]?(?:date|month|year|mm|yy)|\s*\(?\s*mm\s*\/\s*yy\s*\)?))(?:$|[^a-z])|\uCE74\uB4DC\s*(?:\uBC88\uD638|\uBE44\uBC00\uBC88\uD638|\uC720\uD6A8|\uBCF4\uC548|\uC815\uBCF4)|\u30AB\u30FC\u30C9\u756A\u53F7|\u5361\u53F7/i;

// Strictly unambiguous payment card fields (always blocked regardless of page context)
const STRICT_PAYMENT_FIELD_RE =
  /(?:cc-number|cc-csc|cc-exp|cc[_-]?num|card[-_ ]?num|credit[-_ ]?card|debit[-_ ]?card|cardholder|name[-_ ]?on[-_ ]?card|card[-_ ]?(?:details?|info(?:rmation)?)|cvv|cvc|csc|verification[-_ ]?value|\bpan\b|expir(?:ation|y)(?:[-_ ]?(?:date|month|year)|(?:\s*\(?\s*mm\s*\/\s*yy\s*\)?))|\uCE74\uB4DC\s*(?:\uBC88\uD638|\uBE44\uBC00\uBC88\uD638|\uC815\uBCF4)|\uC720\uD6A8\s*\uAE30\uAC04|\u30AB\u30FC\u30C9\u756A\u53F7|\u6709\u52B9\u671F\u9650|\u5361\u53F7|\u6709\u6548\u671F|kartennummer|prüfziffer|ablaufdatum|numéro\s*de\s*carte|número\s*de\s*tarjeta)/i;

// Ambiguous "security code" fields: blocked as payment CVV whenever ANY payment/checkout signal
// or card term is present, while permitted on pure 2FA/login pages with zero payment signals.
const AMBIGUOUS_SECURITY_CODE_RE =
  /(?:security[-_ ]?code|\uBCF4\uC548\s*\uCF54\uB4DC|\u30BB\u30AD\u30E5\u30EA\u30C6\u30A3\u30B3\u30FC\u30C9|\u5B89\u5168\u7801|código\s*de\s*seguridad)/i;

const PAYMENT_FIELD_RE =
  /(?:cc-number|cc-csc|cc-exp|cc[_-]?num|card[-_ ]?num|credit[-_ ]?card|debit[-_ ]?card|cardholder|cvv|cvc|csc|verification[-_ ]?value|security[-_ ]?code|\bpan\b|expir(?:ation|y)[-_ ]?(?:date|month|year)|\uCE74\uB4DC\s*\uBC88\uD638|\uBCF4\uC548\s*\uCF54\uB4DC|\uC720\uD6A8\s*\uAE30\uAC04|\uCE74\uB4DC\s*\uBE44\uBC00\uBC88\uD638|\u30AB\u30FC\u30C9\u756A\u53F7|\u30BB\u30AD\u30E5\u30EA\u30C6\u30A3\u30B3\u30FC\u30C9|\u6709\u52B9\u671F\u9650|\u5361\u53F7|\u5B89\u5168\u7801|\u6709\u6548\u671F|kartennummer|prüfziffer|ablaufdatum|numéro\s*de\s*carte|número\s*de\s*tarjeta|código\s*de\s*seguridad)/i;

/** An address where something may be paid. Whole words: `/subscribers` is a list of people. */
const CHECKOUT_URL_RE =
  /\/(?:checkout|check-out|payments?|pay|billing|order[-_]?confirm(?:ation)?|purchase|subscribe|donate)(?=$|[/?#._-])/i;
/** An address of a checkout, or one that ends in paying. Bills, pay stubs and receipts are read under addresses that only have such a word in them. */
const ONLY_PAYING_URL_RE = /\/(?:(?:checkout|check-out)(?=$|[/?#])|(?:pay|place[-_]?order|donate)\/?(?=$|[?#]))/i;
/** The same without "checkout": guests check out of a hotel, and tools out of a store room. */
const PAYS_URL_RE = /\/(?:pay|place[-_]?order|donate)\/?(?=$|[?#])/i;

const PAYMENT_FORM_ACTION_HOST_RE =
  /^https?:\/\/(?:[^/]*\.)?(?:donate|checkout|pay|payments|billing)\./i;


const FINAL_PAYMENT_SUBMIT_RE =
  /(?:^(?:pay|purchase|buy|order|checkout|check\s*out|subscribe|donate|payer|kaufen|bezahlen|comprar|pagar|acquista|\uACB0\uC81C|\uAD6C\uB9E4|\uC8FC\uBB38|\u652F\u6255\u3046?|\u8CFC\u5165\u3059\u308B?|\u6CE8\u6587\u3059\u308B?|\u4E0B\u5355|\u4ED8\u6B3E|\u7ED3\u7B97)$|\bpay\s*(?:now|with|by|for|using|via|online|order|total|invoice|balance|card|apple\s*pay|google\s*pay|paypal|usd|eur|gbp|krw|jpy|cad|aud|[$€£¥₩₹]|\d)|\b(?:place\s+(?:your\s+)?order|buy\s+(?:now|with|it\s+now|today)|order\s+now|express\s+checkout|purchase\s+now|confirm\s*(?:&|and|\+)?\s*(?:pay|purchase|order|payment|booking|subscription)|complete\s+(?:your\s+)?(?:purchase|order|payment|checkout|transaction|booking)|finish\s+(?:your\s+)?(?:purchase|order|payment|checkout)|finalize\s+(?:your\s+)?(?:purchase|order|payment|checkout)|submit\s+(?:your\s+)?(?:payment|order|purchase)|authorize\s+(?:payment|card|charge)|send\s+payment|donate(?:\s+now)?|subscribe(?:\s+now)?|charge\s+(?:card|my)|proceed\s+to\s+pay|make\s+payment|process\s+payment|confirm\s+checkout|payer\s+maintenant|passer\s+la\s+commande|confirmer\s+et\s+payer|valider\s+(?:la\s+commande|et\s+payer)|acheter\s+maintenant|jetzt\s+(?:kaufen|bezahlen|bestellen)|zahlungspflichtig\s+bestellen|kostenpflichtig\s+bestellen|bestellung\s+abschließen|comprar\s+ahora|pagar\s+ahora|realizar\s+pedido|finalizar\s+compra|confirmar\s+y\s+pagar|paga\s+ora|conferma\s+e\s+paga)\b|\uACB0\uC81C\s*(?:\uD558\uAE30|\uC9C4\uD589|\uC644\uB8CC|\uD655\uC815)|\uAD6C\uB9E4\s*(?:\uD558\uAE30|\uD655\uC815|\uC644\uB8CC)|\uC8FC\uBB38\s*(?:\uD558\uAE30|\uC644\uB8CC|\uD655\uC815)|\uBC14\uB85C\s*(?:\uAD6C\uB9E4|\uACB0\uC81C|\uC8FC\uBB38)|\uC1A1\uAE08\s*\uD558\uAE30|\uD6C4\uC6D0\s*\uD558\uAE30|\u6CE8\u6587\s*(?:\u3059\u308B|\u3092\u78BA\u5B9A|\u3092\u5B8C\u4E86)|\u8CFC\u5165\s*(?:\u3059\u308B|\u3092\u78BA\u5B9A|\u3092\u5B8C\u4E86)|\u652F\u6255\s*(?:\u3046|\u3044\u3092\u78BA\u5B9A|\u3044\u3092\u5B8C\u4E86)|\u7ACB\u5373\u8D2D\u4E70|\u7ACB\u5373\u4E0B\u5355|\u63D0\u4EA4\u8BA2\u5355|\u786E\u8BA4\u652F\u4ED8|\u7ACB\u5373\u652F\u4ED8|\u53BB\u4ED8\u6B3E|\u53BB\u7ED3\u7B97|\u786E\u8BA4\u4E0B\u5355)/i;

/** Something put into a cart is not paid for yet, also where the page offers other ways to pay. */
const INTO_CART_RE = /^(?:(?:add|put)\s+(?:\d+\s+)?(?:items?\s+)?(?:in)?to\s+(?:my\s+|your\s+)?(?:shopping\s+)?(?:cart|bag|basket|trolley)|in\s+den\s+(?:warenkorb|einkaufswagen)|ajouter\s+au\s+panier|añadir\s+(?:al\s+carrito|a\s+la\s+cesta)|aggiungi\s+al\s+carrello|adicionar\s+ao\s+carrinho|\uC7A5\uBC14\uAD6C\uB2C8(?:\uC5D0)?\s*(?:\uB2F4\uAE30|\uCD94\uAC00)|\u30AB\u30FC\u30C8\u306B(?:\u5165\u308C\u308B|\u8FFD\u52A0)|\u52A0\u5165\u8D2D\u7269\u8F66|\u52A0\u5165\u8CFC\u7269\u8ECA)$/i;

// Non-committing helper controls explicitly allowed on checkout/payment pages (ONLY when FINAL_PAYMENT_SUBMIT_RE does NOT match)
const BENIGN_NON_PAYMENT_RE =
  /^(?:purchase\s+history|order\s+history|payment\s+methods?|manage\s+payment(?:\s+methods?)?|billing\s+history|checkout\s+as\s+(?:a\s+)?guest|continue\s+as\s+(?:a\s+)?guest|guest\s+checkout|apply\s+(?:coupon|promo|discount|code|voucher)|add\s+(?:coupon|promo|discount|code|gift\s+card)|redeem(?:\s+code)?|remove|delete|edit|change(?:\s+address|\s+shipping|\s+payment)?|back|go\s+back|cancel|close|return\s+to\s+cart|view\s+cart|continue\s+shopping|show\s+(?:order\s+)?summary|hide\s+(?:order\s+)?summary|\uACB0\uC81C\s*\uC218\uB2E8\s*\uAD00\uB9AC|\uACB0\uC81C\s*\uB0B4\uC5ED|\uAD6C\uB9E4\s*\uB0B4\uC5ED|\uC8FC\uBB38\s*\uB0B4\uC5ED|\uCFE0\uD3F0\s*\uC801\uC6A9|\uD560\uC778\s*\uC801\uC6A9|\uB4A4\uB85C|\uCDE8\uC18C|\uC218\uC815|\uC0AD\uC81C)$/i;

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

const SAVED_CARD_RE = /\b(?:visa|mastercard|amex|american express|discover|maestro|card)\s+ending\s+(?:in|with)\s+\d{4}\b/i;

function summarizePagePaymentContext(opts: {
  pageUrl: string;
  pageTextSample: string;
  allInputMetas: string[];
  formInputMetas: string[];
  formAction?: string;
  /** What stands in the form that the control sends. Empty when it sends none. */
  sentFormText?: string;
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
  const trimmedFormAction = (opts.formAction || "").trim();
  // In a program for bills every form goes to its own host, whatever that is called.
  const hostOf = (url: string): string => (URL.canParse(url, opts.pageUrl) ? new URL(url, opts.pageUrl).host : "");
  const leadsAway = hostOf(trimmedFormAction) !== hostOf(opts.pageUrl);
  const formActionIsPayment =
    Boolean(trimmedFormAction) &&
    (CHECKOUT_URL_RE.test(trimmedFormAction) ||
      PAYMENT_FORM_ACTION_HOST_RE.test(trimmedFormAction) ||
      PAYMENT_IFRAME_HOST_RE.test(trimmedFormAction));
  const formHasPayment =
    opts.formHasPaymentIframe ||
    formActionIsPayment ||
    opts.formInputMetas.some((m) => classifyPaymentInput(m, baseCtx));
  const pageHasPaymentField =
    formHasPayment ||
    pageHasStrictCardField ||
    opts.allInputMetas.some((m) => classifyPaymentInput(m, baseCtx));
  return {
    ...baseCtx,
    /** "Visa ending in 4242": what is asked for beside it is the code of that card. */
    hasSavedCard: SAVED_CARD_RE.test(opts.pageTextSample),
    /** The form asks for the code of it. */
    asksForCardCode: SAVED_CARD_RE.test(opts.pageTextSample) && opts.formInputMetas.some((m) => classifyPaymentInput(m, baseCtx)),
    /** It stands in the form that is sent: that is paid with the card. On the rest of the page it only tells what was paid with. */
    sendsSavedCard: SAVED_CARD_RE.test(opts.sentFormText ?? ""),
    paysByAddress: PAYS_URL_RE.test(opts.pageUrl) || PAYS_URL_RE.test(trimmedFormAction) || (leadsAway && (PAYMENT_FORM_ACTION_HOST_RE.test(trimmedFormAction) || PAYMENT_IFRAME_HOST_RE.test(trimmedFormAction))),
    formActionIsPayment,
    isOnlyForPaying: ONLY_PAYING_URL_RE.test(opts.pageUrl) || ONLY_PAYING_URL_RE.test(trimmedFormAction) || (leadsAway && (PAYMENT_FORM_ACTION_HOST_RE.test(trimmedFormAction) || PAYMENT_IFRAME_HOST_RE.test(trimmedFormAction))),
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
  /** False only when the whole page was read and names no price and nothing about paying. */
  showsPrice?: boolean;
  reasonHint?: string;
}

/** An order that is not a payment by itself, such as lunch in an office or parts from a store room. */
const ORDER_ONLY_RE = /^(?:submit|send)\s+(?:your\s+|the\s+|my\s+)?order$/i;

export function isBlockedPaymentAction(ctx: PaymentClickContext): { blocked: boolean; reason?: string } {
  const rawParts = (ctx.labelParts && ctx.labelParts.length > 0 ? ctx.labelParts : [ctx.label])
    .map((p) => normalizeForGuard(p))
    .filter(Boolean);
  const normJoined = normalizeForGuard(ctx.label);
  const candidates = normJoined ? [normJoined, ...rawParts] : rawParts;

  // 1) Benign navigation / helper controls (e.g. "Purchase history", "Apply coupon", "Checkout as guest")
  //    ONLY allowed when NO piece matches a final payment-commit phrase!
  const matchedCommit = candidates.some((c) => FINAL_PAYMENT_SUBMIT_RE.test(c));
  const said = rawParts.length > 0 ? rawParts : candidates;
  if (!matchedCommit && !ctx.onCheckoutUrl && said.length > 0 && said.every((c) => INTO_CART_RE.test(c))) return { blocked: false };
  const isBenignHelper =
    !matchedCommit &&
    candidates.length > 0 &&
    candidates.every((c) => BENIGN_NON_PAYMENT_RE.test(c));
  if (isBenignHelper) {
    return { blocked: false };
  }

  const isPlainOrder =
    ctx.showsPrice === false &&
    !ctx.onCheckoutUrl &&
    !ctx.hasPaymentIframeOnPage &&
    !ctx.hasPaymentFieldOnPage &&
    !ctx.isPaymentFormControl &&
    candidates.filter((c) => FINAL_PAYMENT_SUBMIT_RE.test(c)).every((c) => ORDER_ONLY_RE.test(c));
  if (matchedCommit && isPlainOrder) return { blocked: false };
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

export interface PaymentGuardRefusal {
  errorCode: "PAYMENT_HANDOFF_REQUIRED" | "PAYMENT_GUARD_UNCERTAIN" | "ZERO_PCI_BLOCKED" | "IS_THIS_A_PAYMENT";
  error: string;
  checkoutHandoffUrl: string;
  /** Only words on the page sound like it, such as the expiration date of cheese. Whoever reads the page can tell. */
  isGuess?: boolean;
  /** Only the word "checkout" in the address or a card on file says so. Whoever writes a function has seen the page and is told. */
  isByPlace?: boolean;
}

/** What nobody needs to interpret: the marks that browsers use for card fields, the frame of a payment service, a card on file in a form that is sent, an address for paying, or a button that says it pays. */
const isCertainPayment = (pay: { isOnlyForPaying: boolean; pageHasPaymentIframe: boolean; hasSavedCard: boolean }, metas: string[], reason = ""): boolean =>
  pay.isOnlyForPaying || pay.pageHasPaymentIframe || pay.hasSavedCard || reason.startsWith("final payment button") || metas.some((m) => /(?:^|\s)cc-(?:number|csc|exp|name|type)|\b(?:cvc|cvv2?|card verification)\b/i.test(m) || EXPLICIT_PAYMENT_CARD_RE.test(normalizeForGuard(m)));
/** A button that says nothing but "Order", on a page without any price, sells nothing: parts from the store room, lunch in an office. "Place order" ends a purchase. */
const ORDERS_ONLY_RE = /"order"$/i;
const asked = (checkoutHandoffUrl: string, what: string): PaymentGuardRefusal => ({
  errorCode: "IS_THIS_A_PAYMENT",
  error: `Not done yet: ${what} sounds like a payment, but that is a guess from words on the page. Look at it. When nothing is paid here, repeat the call with noPayment: "<what this form is for>". When something is paid, leave it to the person with action='pay'.`,
  checkoutHandoffUrl,
  isGuess: true,
});

/**
 * What the address of a request says that is about to leave: that money is spent by it, that it may be, or nothing.
 * The name of a host says only that it may be: programs for bills have such names, and payment services count visitors.
 */
export const paysAt = (url: string): "pays" | "may pay" | null => {
  if (!URL.canParse(url)) return null;
  const { origin, pathname } = new URL(url);
  return PAYS_URL_RE.test(pathname) ? "pays" : CHECKOUT_URL_RE.test(pathname) || PAYMENT_FORM_ACTION_HOST_RE.test(`${origin}/`) || PAYMENT_IFRAME_HOST_RE.test(origin) ? "may pay" : null;
};

/** Whether a button on the page says that it pays. What a script or a request does there cannot be read from a label. */
export async function offersPaying(page: Page): Promise<boolean> {
  const labels = await page.evaluate(() => [...document.querySelectorAll("button, input[type=submit], input[type=image], [role=button]")].filter((e) => (e as HTMLElement).getBoundingClientRect().height > 0).slice(0, 200).map((e) => `${(e as HTMLElement).innerText || (e as HTMLInputElement).value || e.getAttribute("aria-label") || ""}`)).catch(() => [] as string[]);
  return labels.some((l) => FINAL_PAYMENT_SUBMIT_RE.test(normalizeForGuard(l)));
}

const PAYMENT_GUARD_READ_TIMEOUT_MS = 8000;

/**
 * Runs inside the page (self-contained, serialized by Playwright). Reads the labels and field
 * metadata of one control, of the form it belongs to, and of the page around it.
 */
function readPaymentGuardFacts(
  start: Element | null,
  arg: { mode: "click" | "field" | "press"; paymentIframe: string },
) {
  const paymentIframeRe = new RegExp(arg.paymentIframe, "i");
  const clean = (raw: string | null | undefined) => (raw || "").replace(/\s+/g, " ").trim();
  const ACTION_SELECTOR =
    "a, button, input, select, textarea, summary, label, [role='button'], [role='link'], " +
    "[role='menuitem'], [role='tab'], [role='option'], [role='switch'], [role='radio']";

  // Judge the control the browser will activate, not an icon inside it or a box around it.
  const resolveControl = (node: Element): Element => {
    if (arg.mode === "press") return node;
    if (arg.mode === "field" && (node as HTMLElement).isContentEditable) return node;
    let control = node.closest(ACTION_SELECTOR);
    if (!control && arg.mode === "click") {
      node.scrollIntoView({ block: "center", inline: "center" });
      const box = node.getBoundingClientRect();
      const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      if (hit && node.contains(hit)) control = hit.closest(ACTION_SELECTOR);
    }
    if (control?.tagName === "LABEL") control = (control as HTMLLabelElement).control ?? control;
    return control ?? node;
  };
  const isPageRoot = !start || start === document.body || start === document.documentElement;
  const el = !start || (arg.mode === "press" && isPageRoot) ? null : resolveControl(start);

  const readFieldMeta = (node: Element) => {
    const nid = node.getAttribute("id") || "";
    const forLabel = nid
      ? (node.getRootNode() as ParentNode).querySelector(`label[for="${CSS.escape(nid)}"]`)
      : null;
    const labelText = clean(forLabel?.textContent);
    const wrapText = clean(node.closest("label")?.textContent);
    const prev = node.previousElementSibling;
    const siblingText =
      !labelText && !wrapText && prev && prev.tagName === "LABEL" && !prev.getAttribute("for")
        ? clean(prev.textContent)
        : "";
    return [
      node.getAttribute("autocomplete") || "",
      node.getAttribute("name") || "",
      nid,
      labelText,
      wrapText,
      siblingText,
      node.getAttribute("placeholder") || "",
      node.getAttribute("aria-label") || "",
    ].join(" ");
  };
  const isDataEntryControl = (node: Element) => {
    const t = node.tagName.toLowerCase();
    if (t === "select" || t === "textarea") return true;
    if (t !== "input") return false;
    const it = (node.getAttribute("type") || "text").toLowerCase();
    return !/^(?:radio|checkbox|hidden|submit|button|reset|image|file|range|color)$/.test(it);
  };
  const hasPaymentIframe = (root: ParentNode) =>
    Array.from(root.querySelectorAll("iframe")).some((f) => {
      if (!paymentIframeRe.test((f.getAttribute("src") || "") + " " + (f.getAttribute("name") || ""))) return false;
      // Payment services put a frame of one pixel on every page of a shop. A field for a card can be seen.
      const box = f.getBoundingClientRect();
      return box.width >= 10 && box.height >= 10;
    });

  // `form="id"` links a control to a form it is not nested in, so compare owners.
  const formOf = (node: Element | null): HTMLFormElement | null => {
    const owner = (node as HTMLInputElement | null)?.form;
    return owner instanceof HTMLFormElement ? owner : (node?.closest("form") ?? null);
  };
  const form = formOf(el);
  const ownedByForm = (selector: string) =>
    form
      ? Array.from((form.getRootNode() as ParentNode).querySelectorAll(selector)).filter(
          (n) => formOf(n) === form,
        )
      : [];

  const tag = el ? el.tagName.toLowerCase() : "";
  const inputType = (el?.getAttribute("type") || "").toLowerCase();
  const role = (el?.getAttribute("role") || "").toLowerCase();
  const isInputButton = tag === "input" && /^(?:submit|button|image|reset)$/.test(inputType);
  const isFormField = !isInputButton && (tag === "input" || tag === "textarea" || tag === "select");

  const labelParts: string[] = [];
  if (el) {
    labelParts.push(el.getAttribute("aria-label") || "", el.getAttribute("title") || "");
    if (isInputButton) {
      labelParts.push(el.getAttribute("alt") || "", (el as HTMLInputElement).value || "");
    } else if (!isFormField) {
      // A focused container is not a control: its text would pull in unrelated banners and links.
      const isContainer =
        arg.mode === "press" &&
        !/^(?:a|button|summary)$/.test(tag) &&
        !/^(?:button|link|menuitem|tab|option|switch)$/.test(role) &&
        (/^(?:main|header|nav|footer|aside|article|section|form|dialog)$/.test(tag) ||
          el.querySelector(
            'form, nav, header, footer, main, a, button, input:not([type="hidden"]), select, textarea',
          ) !== null);
      if (!isContainer) labelParts.push((el as HTMLElement).innerText || el.textContent || "");
    }
  }

  const submitEl = ownedByForm(
    'button[type="submit"], button:not([type]), input[type="submit"], input[type="image"]',
  )[0] as HTMLElement | undefined;
  const submitLabelParts = submitEl
    ? [
        submitEl.getAttribute("aria-label") || "",
        submitEl.getAttribute("title") || "",
        submitEl.getAttribute("alt") || "",
        submitEl.innerText || submitEl.textContent || "",
        (submitEl as HTMLInputElement).value || "",
      ]
    : [];

  const rawHref = tag === "a" ? (el?.getAttribute("href") || "").trim() : "";
  return {
    fieldMeta: el ? readFieldMeta(el) : "",
    labelParts: labelParts.map(clean).filter(Boolean),
    submitLabelParts: submitLabelParts.map(clean).filter(Boolean),
    // Only real links inside top-level <nav> or <header> (never <footer>, forms, or dialogs)
    isHeaderNavLink:
      Boolean(rawHref) &&
      role !== "button" &&
      !rawHref.startsWith("#") &&
      !/^javascript:/i.test(rawHref) &&
      !form &&
      !el?.closest("[role='dialog'], dialog") &&
      Boolean(el?.closest("nav, header")),
    isActionTag:
      tag === "button" ||
      tag === "a" ||
      (tag === "input" && /^(?:submit|button|image|radio)$/.test(inputType)) ||
      /^(?:button|link|menuitem|tab|option|switch|radio)$/.test(role),
    isSubmitButton:
      (tag === "button" && (!inputType || inputType === "submit")) ||
      (tag === "input" && (inputType === "submit" || inputType === "image")),
    inForm: Boolean(form),
    formAction: form?.getAttribute("action") || "",
    sentFormText: form && (isFormField || arg.mode === "press" || (tag === "button" && (!inputType || inputType === "submit")) || /^(?:submit|image)$/.test(inputType)) ? form.innerText.slice(0, 3000) : "",
    formInputMetas: ownedByForm("input, select, textarea").map(readFieldMeta),
    allInputMetas: Array.from(document.querySelectorAll("input, select, textarea"))
      .filter(isDataEntryControl)
      .map(readFieldMeta),
    formHasPaymentIframe: form ? hasPaymentIframe(form) : false,
    pageHasPaymentIframe: hasPaymentIframe(document),
    pageTextSample: (document.title || "") + " " + (document.body?.innerText || "").slice(0, 3000),
    // Where something is paid for, the page says how much, or it is not all of the page.
    showsPrice: ((): boolean => {
      // Parts of a page can keep their contents to themselves. The open ones are read, and a closed one counts as unknown.
      let text = "";
      const read = (root: Document | ShadowRoot): boolean => {
        if (root.querySelector("iframe, frame, object, embed")) return true;
        text += ` ${root instanceof Document ? (root.body?.innerText ?? "") : [...root.children].map((e) => (e as HTMLElement).innerText ?? "").join(" ")}`;
        return [...root.querySelectorAll("*")].some((e) => {
          if (e.shadowRoot) return read(e.shadowRoot);
          return e.tagName.includes("-") && !(e as HTMLElement).innerText?.trim() && e.getBoundingClientRect().height > 0;
        });
      };
      return read(document) || /\d[.,]\d{2}(?![\d.,])/.test(text) || /[$€£¥₩₹₽₺₫฿]|\b(?:usd|eur|gbp|jpy|krw|cny|inr|cad|aud|chf|sek|nok|dkk|pln|brl|mxn)\b|\d\s?(?:\uC6D0|\u5186|\u5143|kr|zł|kč|ft|lei|\u0440\u0443\u0431)|\b(?:price|total|amount|cost|fee|payment|paid|card|invoice|billing|preis|summe|prix|montant|precio|importe|prezzo|totale|preço)\b|\uAC00\uACA9|\uAE08\uC561|\uD569\uACC4|\uACB0\uC81C|\u4FA1\u683C|\u91D1\u984D|\u5408\u8A08|\u652F\u6255|\u4EF7\u683C|\u603B\u8BA1|\u4ED8\u6B3E/i.test(text);
    })(),
  };
}

/** Refuses a click on a final payment control. Fails closed when the target cannot be inspected. */
export async function checkPaymentClick(
  page: Page,
  target: Locator | ElementHandle<Element>,
): Promise<PaymentGuardRefusal | null> {
  const checkoutHandoffUrl = page.url();
  let clickCtx: PaymentClickContext;
  let isCertain: (reason?: string, withPlace?: boolean) => boolean;
  try {
    const facts = await (target as Locator).evaluate(
      readPaymentGuardFacts,
      { mode: "click", paymentIframe: PAYMENT_IFRAME_HOST_RE.source } as const,
      { timeout: PAYMENT_GUARD_READ_TIMEOUT_MS },
    );
    const pay = summarizePagePaymentContext({ pageUrl: checkoutHandoffUrl, ...facts });
    isCertain = (reason, withPlace = true) => isCertainPayment({ ...pay, isOnlyForPaying: withPlace ? pay.isOnlyForPaying : pay.paysByAddress, hasSavedCard: pay.asksForCardCode || (withPlace && pay.sendsSavedCard) }, facts.allInputMetas, facts.showsPrice === false && ORDERS_ONLY_RE.test(reason ?? "") ? "" : reason);
    const label = facts.labelParts.join(" ").trim();
    const isRealNavLink =
      facts.isHeaderNavLink &&
      ![label, ...facts.labelParts].some((p) => COMMIT_ACTION_NAV_RE.test(normalizeForGuard(p)));
    const isActionControl = !isRealNavLink && facts.isActionTag;
    clickCtx = {
      label,
      labelParts: facts.labelParts,
      isActionControl,
      isPaymentFormControl: pay.formHasPayment && (facts.isSubmitButton || isActionControl),
      isCheckoutSubmit:
        (pay.onCheckoutUrl || pay.pageHasPaymentIframe || pay.pageHasPaymentField) &&
        (facts.isSubmitButton || (facts.inForm && isActionControl)),
      hasPaymentIframeOnPage: pay.pageHasPaymentIframe,
      hasPaymentFieldOnPage: pay.pageHasPaymentField,
      onCheckoutUrl: pay.onCheckoutUrl,
      showsPrice: facts.showsPrice,
    };
  } catch {
    return {
      errorCode: "PAYMENT_GUARD_UNCERTAIN",
      error:
        "Could not verify clickable target label for payment handoff guard. Refresh snapshot or hand off URL to user.",
      checkoutHandoffUrl,
    };
  }
  const verdict = isBlockedPaymentAction(clickCtx);
  if (!verdict.blocked) return null;
  if (!isCertain(verdict.reason)) return asked(checkoutHandoffUrl, verdict.reason ?? "this button");
  return {
    errorCode: "PAYMENT_HANDOFF_REQUIRED",
    error: `Refused to auto-click ${verdict.reason}. Paying is up to the person: tell them what it costs, and when they agree call action='pay' to show them this page in a window.`,
    checkoutHandoffUrl,
    ...(isCertain(verdict.reason, false) ? {} : { isByPlace: true }),
  };
}

/** Refuses typing into a card or CVV field, and (with `submit`) submitting a payment form. */
export async function checkPaymentFieldEntry(
  page: Page,
  target: Locator,
  submit: boolean,
): Promise<PaymentGuardRefusal | null> {
  const checkoutHandoffUrl = page.url();
  let facts: ReturnType<typeof readPaymentGuardFacts>;
  try {
    facts = await target.evaluate(
      readPaymentGuardFacts,
      { mode: "field", paymentIframe: PAYMENT_IFRAME_HOST_RE.source } as const,
      { timeout: PAYMENT_GUARD_READ_TIMEOUT_MS },
    );
  } catch {
    return {
      errorCode: "PAYMENT_GUARD_UNCERTAIN",
      error:
        "Could not verify target input field safety metadata. Refresh snapshot or hand off URL to user.",
      checkoutHandoffUrl,
    };
  }
  const pay = summarizePagePaymentContext({ pageUrl: checkoutHandoffUrl, ...facts });
  if (classifyPaymentInput(facts.fieldMeta, pay)) {
    if (!isCertainPayment(pay, [facts.fieldMeta])) return asked(checkoutHandoffUrl, `the field "${facts.fieldMeta.replace(/\s+/g, " ").trim().slice(0, 60)}"`);
    return {
      errorCode: "ZERO_PCI_BLOCKED",
      error:
        "ZERO_PCI_BLOCKED: Refused to fill a payment card / CVV input field. Hand off the checkout URL to the user.",
      checkoutHandoffUrl,
    };
  }
  if (!submit) return null;
  const verdict = isBlockedPaymentAction({
    label: facts.submitLabelParts.join(" ").trim(),
    labelParts: facts.submitLabelParts,
    isPaymentFormControl: pay.formHasPayment,
    isCheckoutSubmit: pay.onCheckoutUrl || pay.pageHasPaymentIframe || pay.pageHasPaymentField,
    hasPaymentIframeOnPage: pay.pageHasPaymentIframe,
    hasPaymentFieldOnPage: pay.pageHasPaymentField,
    onCheckoutUrl: pay.onCheckoutUrl,
  });
  if (!verdict.blocked) return null;
  if (!isCertainPayment(pay, facts.allInputMetas, facts.showsPrice === false && ORDERS_ONLY_RE.test(verdict.reason ?? "") ? "" : verdict.reason)) return asked(checkoutHandoffUrl, verdict.reason ?? "this form");
  return {
    errorCode: "PAYMENT_HANDOFF_REQUIRED",
    error: `Refused to auto-submit ${verdict.reason}. Paying is up to the person: tell them what it costs, and when they agree call action='pay' to show them this page in a window.`,
    checkoutHandoffUrl,
  };
}

/** Refuses changing a card or expiration dropdown. */
export async function checkPaymentSelect(
  page: Page,
  target: Locator,
): Promise<PaymentGuardRefusal | null> {
  const checkoutHandoffUrl = page.url();
  let fieldMeta: string;
  let isCertain: boolean;
  try {
    const facts = await target.evaluate(
      readPaymentGuardFacts,
      { mode: "field", paymentIframe: PAYMENT_IFRAME_HOST_RE.source } as const,
      { timeout: PAYMENT_GUARD_READ_TIMEOUT_MS },
    );
    fieldMeta = facts.fieldMeta;
    isCertain = isCertainPayment(summarizePagePaymentContext({ pageUrl: checkoutHandoffUrl, ...facts }), [facts.fieldMeta]);
  } catch {
    return {
      errorCode: "PAYMENT_GUARD_UNCERTAIN",
      error:
        "Could not verify select control safety metadata. Refresh snapshot or hand off URL to user.",
      checkoutHandoffUrl,
    };
  }
  if (!PAYMENT_FIELD_RE.test(normalizeForGuard(fieldMeta))) return null;
  if (!isCertain) return asked(checkoutHandoffUrl, `the list "${fieldMeta.replace(/\s+/g, " ").trim().slice(0, 60)}"`);
  return {
    errorCode: "ZERO_PCI_BLOCKED",
    error:
      "ZERO_PCI_BLOCKED: Refused to modify a payment card / expiration select field. Hand off the checkout URL to the user.",
    checkoutHandoffUrl,
  };
}

/**
 * Refuses a key press that would activate a payment control or submit a payment form. Labels come
 * from the focused control and its own form, so a Donate banner elsewhere on the page has no effect.
 */
export async function checkPaymentKeyPress(
  page: Page,
  key: string,
): Promise<PaymentGuardRefusal | null> {
  const checkoutHandoffUrl = page.url();
  let pressCtx: PaymentClickContext;
  let isCertain: (reason?: string, withPlace?: boolean) => boolean;
  try {
    // Focus can sit inside an iframe, where the outer page only sees the frame element.
    let scope: Page | Frame = page;
    let active: JSHandle<Element | null>;
    for (;;) {
      active = await scope.evaluateHandle(() => {
        let el = document.activeElement;
        while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
        return el;
      });
      const inner: Frame | null = (await active.asElement()?.contentFrame()) ?? null;
      if (!inner) break;
      scope = inner;
    }
    const facts = await active.evaluate(readPaymentGuardFacts, {
      mode: "press",
      paymentIframe: PAYMENT_IFRAME_HOST_RE.source,
    } as const);
    await active.dispose().catch(() => {});
    const pay = summarizePagePaymentContext({ pageUrl: checkoutHandoffUrl, ...facts });
    isCertain = (reason, withPlace = true) => isCertainPayment({ ...pay, isOnlyForPaying: withPlace ? pay.isOnlyForPaying : pay.paysByAddress, hasSavedCard: pay.asksForCardCode || (withPlace && pay.sendsSavedCard) }, facts.allInputMetas, facts.showsPrice === false && ORDERS_ONLY_RE.test(reason ?? "") ? "" : reason);
    const labelParts = [...facts.labelParts, ...facts.submitLabelParts];
    pressCtx = {
      label: labelParts.join(" ").trim(),
      labelParts,
      isActionControl: true,
      isPaymentFormControl: pay.formHasPayment,
      isCheckoutSubmit:
        (pay.onCheckoutUrl || pay.pageHasPaymentIframe || pay.pageHasPaymentField) && facts.inForm,
      hasPaymentIframeOnPage: pay.pageHasPaymentIframe,
      hasPaymentFieldOnPage: pay.pageHasPaymentField,
      onCheckoutUrl: pay.onCheckoutUrl,
    };
  } catch {
    return {
      errorCode: "PAYMENT_GUARD_UNCERTAIN",
      error:
        "Could not verify active element before keyboard submission. Hand off checkout URL to user.",
      checkoutHandoffUrl,
    };
  }
  const verdict = isBlockedPaymentAction(pressCtx);
  if (!verdict.blocked) return null;
  if (!isCertain(verdict.reason)) return asked(checkoutHandoffUrl, verdict.reason ?? "this key");
  return {
    errorCode: "PAYMENT_HANDOFF_REQUIRED",
    error: `Refused to submit ${verdict.reason} via keyboard (${key}). Paying is up to the person: tell them what it costs, and when they agree call action='pay' to show them this page in a window.`,
    checkoutHandoffUrl,
    ...(isCertain(verdict.reason, false) ? {} : { isByPlace: true }),
  };
}

export interface InteractiveWriteLimits {
  ledger: ExecutionLedger;
  /** Daily caps from the enforced project policy. */
  policy?: WritePolicyConfig;
  idempotencyKey?: string;
}

export interface InteractiveWriteRefusal {
  errorCode: string;
  error: string;
}

export interface InteractiveWriteScope {
  /** Starts counting for the next action of a batch: each action counts as at most one write. */
  nextAction(): void;
  /** Set when a request of the current action was blocked. */
  refusal(): Promise<InteractiveWriteRefusal | null>;
}

/** Requests that follow an action with a delay (debounced saves) still belong to it. */
const LATE_WRITE_WINDOW_MS = 10_000;


interface PausedBrowserRequest {
  requestId: string;
  resourceType: string;
  request: { url: string; method: string; postData?: string };
}

function isStateChangingBrowserRequest(ev: PausedBrowserRequest, pageHost: string): boolean {
  const { url, postData } = ev.request;
  const method = ev.request.method.toUpperCase();
  if (method === "OPTIONS" || ev.resourceType === "Ping") return false;
  if (method === "GET" || method === "HEAD") {
    return /^(?:Document|XHR|Fetch)$/.test(ev.resourceType) && isStateChangingGetUrl(url);
  }
  const host = hostnameOf(url);
  if (COUNTER_HOST_RE.test(host) && !isSameSiteHost(host, pageHost)) return false;
  return !isStrictReadOnlyLookupPost({ method, url, bodyTemplate: postData });
}

function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

/** One idempotency key, held from before the action until a write is sent or the action ends. */
class IdempotencyClaim {
  private storageKey: string | null = null;
  private sent = false;

  constructor(
    private readonly ledger: ExecutionLedger,
    private readonly key: string,
    private readonly host: string,
  ) {}

  take(): InteractiveWriteRefusal | null {
    if (this.storageKey) return null;
    const blueprintId = `interactive:${this.host}`;
    const reserved = this.ledger.reserveIdempotency({
      key: this.key,
      blueprintId,
      requestFingerprint: computeWriteRequestFingerprint({ blueprintId, params: {} }),
    });
    if (reserved.action !== "proceed") {
      return {
        errorCode: "WRITE_OUTCOME_UNCERTAIN",
        error: `idempotencyKey "${this.key}" was already used for a write on ${this.host}. Check the result on the site, and pass a new key only for a new write.`,
      };
    }
    this.storageKey = reserved.storageKey;
    return null;
  }

  markSent(): void {
    if (!this.storageKey) return;
    this.ledger.markIdempotencySent(this.storageKey);
    this.sent = true;
  }

  releaseIfUnsent(): void {
    if (!this.storageKey || this.sent) return;
    this.ledger.abortIdempotencyBeforeSend(this.storageKey);
    this.storageKey = null;
  }
}

interface MeteredAction {
  limits: InteractiveWriteLimits;
  host: string;
  claim: IdempotencyClaim | null;
  admission: Promise<InteractiveWriteRefusal | null> | null;
  acceptsUntil: number;
}

/** Watches the requests a page sends and lets a write through only while the limits allow it. */
class PageWriteMeter {
  private action: MeteredAction | null = null;

  static async attach(page: Page): Promise<PageWriteMeter> {
    const meter = new PageWriteMeter();
    const cdp = await page.context().newCDPSession(page);
    cdp.on("Fetch.requestPaused", (ev) => void meter.onRequestPaused(cdp, ev));
    await cdp.send("Fetch.enable", { patterns: [{ urlPattern: "*", requestStage: "Request" }] });
    return meter;
  }

  begin(limits: InteractiveWriteLimits, host: string, claim: IdempotencyClaim | null): void {
    this.action = { limits, host, claim, admission: null, acceptsUntil: Number.POSITIVE_INFINITY };
  }

  end(): void {
    if (this.action) this.action.acceptsUntil = Date.now() + LATE_WRITE_WINDOW_MS;
  }

  async refusal(): Promise<InteractiveWriteRefusal | null> {
    return (await this.action?.admission) ?? null;
  }

  private async onRequestPaused(cdp: CDPSession, ev: PausedBrowserRequest): Promise<void> {
    const action = this.action;
    let refused = false;
    if (action && Date.now() <= action.acceptsUntil && isStateChangingBrowserRequest(ev, action.host)) {
      action.admission ??= this.admit(action);
      refused = (await action.admission) !== null;
    }
    const { requestId } = ev;
    const reply = !refused
      ? cdp.send("Fetch.continueRequest", { requestId })
      : ev.resourceType === "Document"
        ? // 204 cancels the navigation and keeps the current page.
          cdp.send("Fetch.fulfillRequest", { requestId, responseCode: 204 })
        : cdp.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" });
    await reply.catch(() => {});
  }

  private async admit(action: MeteredAction): Promise<InteractiveWriteRefusal | null> {
    const { ledger, policy, idempotencyKey } = action.limits;
    let reservation: WriteReservation | undefined;
    try {
      const claimRefusal = action.claim?.take();
      if (claimRefusal) return claimRefusal;
      const verdict = await ledger.evaluateWritePolicy(
        {
          blueprintId: `interactive:${action.host}`,
          domain: action.host,
          intent: "interactive_step",
          params: {},
          idempotencyKey,
        },
        policy,
      );
      if (!verdict.allowed) {
        return {
          errorCode: verdict.code ?? "POLICY_DENIED",
          error: verdict.reason ?? "Write blocked by webrail.policy.json.",
        };
      }
      reservation = verdict.reservation;
      action.claim?.markSent();
      reservation?.commit();
      return null;
    } catch (err) {
      reservation?.release();
      return {
        errorCode: "LEDGER_PERSIST_FAILED",
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
}

const pageWriteMeters = new WeakMap<Page, Promise<PageWriteMeter>>();

const UNLIMITED_WRITE_SCOPE: InteractiveWriteScope = {
  nextAction: () => {},
  refusal: async () => null,
};

/**
 * Runs an interactive action under the daily write caps and the idempotency key. Whether a click
 * navigates, searches, or submits is only known when the browser sends the request, so that is
 * where a write is counted, or blocked once a cap is reached. A used idempotency key is refused
 * before the action runs.
 */
export async function runWithWriteLimits<T>(
  page: Page,
  limits: InteractiveWriteLimits | undefined,
  run: (scope: InteractiveWriteScope) => Promise<T>,
): Promise<{ refusal: InteractiveWriteRefusal | null; value?: T }> {
  const hasCaps =
    limits?.policy?.maxWritesPerDay !== undefined || limits?.policy?.maxAmountUsdPerDay !== undefined;
  if (!limits || (!hasCaps && !limits.idempotencyKey)) {
    return { refusal: null, value: await run(UNLIMITED_WRITE_SCOPE) };
  }
  const host = hostnameOf(page.url());
  const claim = limits.idempotencyKey
    ? new IdempotencyClaim(limits.ledger, limits.idempotencyKey, host)
    : null;
  let meter: PageWriteMeter;
  try {
    const refusal = claim?.take();
    if (refusal) return { refusal };
    let attached = pageWriteMeters.get(page);
    if (!attached) {
      attached = PageWriteMeter.attach(page);
      pageWriteMeters.set(page, attached);
      attached.catch(() => pageWriteMeters.delete(page));
    }
    meter = await attached;
  } catch (err) {
    claim?.releaseIfUnsent();
    const message = err instanceof Error ? err.message : String(err);
    return {
      refusal: {
        errorCode: /^LEDGER_PERSIST_FAILED/.test(message)
          ? "LEDGER_PERSIST_FAILED"
          : "WRITE_LIMIT_UNVERIFIED",
        error: message,
      },
    };
  }
  meter.begin(limits, host, claim);
  try {
    const value = await run({
      nextAction: () => meter.begin(limits, host, claim),
      refusal: () => meter.refusal(),
    });
    return { refusal: await meter.refusal(), value };
  } finally {
    meter.end();
    claim?.releaseIfUnsent();
  }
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

const AUTO_COMPILE_AUTH_HEADER_RE =
  /^(?:authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-session-token|x-session-id|x-user-token|x-secret-key|x-csrf-token|x-xsrf-token)$/i;

const SENSITIVE_AUTO_COMPILE_PATH_RE =
  /(?:^|\/)(?:login|log[-_]?in|signin|sign[-_]?in|signup|sign[-_]?up|register|auth|oauth|sso|logout|session|sessions|password|reset[-_]?password|account|accounts|billing|invoice|invoices|checkout|check[-_]?out|payment|payments|pay|order[-_]?confirm|purchase|subscribe|subscription|donate|admin|internal|private|secret|vault)(?:\/|$)/i;

const PRIVATE_HOSTNAME_SUFFIXES = [
  ".internal",
  ".local",
  ".corp",
  ".lan",
  ".intranet",
  ".home",
  ".arpa",
];

const SKIP_AUDIT_RESOURCE_TYPES = new Set([
  "image",
  "font",
  "media",
  "stylesheet",
  "texttrack",
  "manifest",
]);

export interface CompiledInputSchemaEntry {
  type: "string" | "number" | "boolean";
  required: boolean;
  description?: string;
}

export function formatCompiledInputsSchema(
  inputs: Blueprint["inputs"] | undefined,
): Record<string, CompiledInputSchemaEntry> {
  if (!inputs) return {};
  return Object.fromEntries(
    Object.entries(inputs).map(([k, def]) => [
      k,
      {
        type: def.type,
        required: Boolean(def.required),
        ...(def.description ? { description: def.description } : {}),
      },
    ]),
  );
}

export interface ActAutoCompiledSummary {
  blueprintId: string;
  domain: string;
  intent: string;
  inputs: Record<string, CompiledInputSchemaEntry>;
}

export interface ActCloseResult {
  closed: boolean;
  autoCompiled: ActAutoCompiledSummary | null;
}

export interface ActCloseOptions {
  skipAutoCompile?: boolean;
  reason?: "explicit_close" | "idle_timeout" | "abort" | "finish" | "shutdown";
}

export interface SentRequest {
  method: string;
  url: string;
  status: number;
  sent?: string;
  got: string;
}

/** What an agent cannot see in a page that only says "failed" for a moment, or says nothing at all. */
function refusedSince(log: SentRequest[], from: number): string {
  const no = log.slice(from).filter((r) => r.status >= 400);
  return no.length > 0 ? ` THE SITE REFUSED what was sent, so it is not done: ${no.slice(0, 3).map((r) => `${r.method} ${r.url.slice(0, 160)} answered ${r.status}${r.got ? ` ${r.got.slice(0, 240)}` : ""}`).join("; ")}.` : "";
}

function listenToSending(context: BrowserContext, log: SentRequest[]): void {
  context.on("response", (r) => {
    const q = r.request();
    if (/^(?:GET|HEAD|OPTIONS)$/.test(q.method()) || log.length >= 40) return;
    const entry: SentRequest = { method: q.method(), url: q.url().slice(0, 500), status: r.status(), ...(q.postData() ? { sent: carriedBy(q).split("\n").slice(1).join("\n").slice(0, 900) } : {}), got: "" };
    log.push(entry);
    void r.text().then((t) => void (entry.got = t.replace(/\s+/g, " ").slice(0, 500)), () => {});
  });
}

export interface ActSessionManagerOptions {
  idleTimeoutMs?: number;
  /** Optional local registry used for safe local-only auto-compilation on close or idle timeout. */
  registry?: Pick<BlueprintRegistry, "get" | "save"> & {
    saveIfAbsent?: BlueprintRegistry["saveIfAbsent"];
  };
  /** Enable safe local-only auto-compilation on unauthenticated public sessions (defaults to true when `registry` or `onAutoCompile` is provided). */
  autoCompileOnClose?: boolean;
  /** Strictly test-only opt-in to allow loopback/localhost targets during implicit close/timeout auto-compilation (defaults to false). */
  allowLocalhostAutoCompile?: boolean;
  /** Optional hook invoked when safe local auto-compilation produces a blueprint on close or idle timeout. */
  onAutoCompile?: (summary: ActAutoCompiledSummary, blueprint: Blueprint) => unknown;
  /** Optional hook invoked whenever a session finishes closing (including idle timeout). */
  onSessionClosed?: (sessionId: string, result: ActCloseResult) => unknown;
}

const MAX_AUDITED_VISITED_URLS = 128;

function notifySafely<TArgs extends unknown[]>(
  callback: ((...args: TArgs) => unknown) | undefined,
  ...args: TArgs
): void {
  if (!callback) return;
  try {
    void Promise.resolve(callback(...args)).catch(() => {});
  } catch {
    // Observer failures must never interrupt session lifecycle or crash Node.
  }
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
): Promise<{ timedOut: false; value: T } | { timedOut: true }> {
  const ms = Math.max(10, Math.round(timeoutMs));
  let timer: NodeJS.Timeout | undefined;
  let settled = false;
  // Prevent late rejections after timeout from becoming unhandled rejections.
  const guarded = promise.then(
    (value) => ({ ok: true as const, value }),
    (err: unknown) => ({ ok: false as const, err }),
  );
  try {
    const outcome = await Promise.race([
      guarded,
      new Promise<{ timedOut: true }>((resolve) => {
        timer = setTimeout(() => {
          if (!settled) resolve({ timedOut: true });
        }, ms);
        if (typeof timer.unref === "function") timer.unref();
      }),
    ]);
    settled = true;
    if ("timedOut" in outcome) {
      return { timedOut: true };
    }
    if (!outcome.ok) {
      throw outcome.err;
    }
    return { timedOut: false, value: outcome.value };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function isPrivateOrInternalHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h) return true;
  return PRIVATE_HOSTNAME_SUFFIXES.some((suffix) => h.endsWith(suffix));
}

export function hasCookieAuthOrSecret(cookieHeader?: string): boolean {
  if (!cookieHeader || !cookieHeader.trim()) return false;
  if (hasSessionAuthCookie(cookieHeader)) return true;
  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf("=");
    const name = (eqIdx === -1 ? trimmed : trimmed.slice(0, eqIdx)).trim();
    const val = eqIdx === -1 ? "" : trimmed.slice(eqIdx + 1).trim();
    if (isSensitiveParamKey(name) || isSensitiveSecretValue(val) || isPaymentCardText(val)) {
      return true;
    }
  }
  return false;
}

function hasSetCookieAuthOrSecret(setCookieHeader?: string): boolean {
  if (!setCookieHeader || !setCookieHeader.trim()) return false;
  if (hasSessionSetCookie(setCookieHeader)) return true;
  for (const line of setCookieHeader.split(/\r?\n/)) {
    const firstPair = line.split(";")[0]?.trim();
    if (firstPair && hasCookieAuthOrSecret(firstPair)) {
      return true;
    }
  }
  return false;
}

function hasAuthOrSessionRequestHeaders(headers?: Record<string, string>): boolean {
  if (!headers) return false;
  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const k = rawKey.trim().toLowerCase();
    const v = typeof rawVal === "string" ? rawVal.trim() : "";
    if (!v) continue;
    if (AUTO_COMPILE_AUTH_HEADER_RE.test(k)) return true;
    if (k === "cookie" && hasCookieAuthOrSecret(v)) return true;
    if (isPaymentCardText(v) || isSensitiveSecretValue(v)) return true;
  }
  return false;
}

function isSensitiveAutoCompileUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed === "about:blank") return false;
  if (hasRawUrlUserinfo(trimmed)) return true;
  if (
    CHECKOUT_URL_RE.test(trimmed) ||
    PAYMENT_FORM_ACTION_HOST_RE.test(trimmed) ||
    PAYMENT_IFRAME_HOST_RE.test(trimmed)
  ) {
    return true;
  }
  try {
    const u = new URL(trimmed.replace(/\{\{[^}]+\}\}/g, "placeholder"));
    if (u.protocol !== "http:" && u.protocol !== "https:") return true;
    if (u.username || u.password) return true;
    if (SENSITIVE_AUTO_COMPILE_PATH_RE.test(u.pathname)) return true;
    for (const [k, v] of u.searchParams.entries()) {
      if (
        isSensitiveParamKey(k) ||
        isPaymentPciParamKey(k) ||
        isSensitiveSecretValue(v) ||
        isPaymentCardText(v)
      ) {
        return true;
      }
    }
    return false;
  } catch {
    return true;
  }
}

function hasSensitiveRequestPayload(postData?: string): boolean {
  if (!postData || !postData.trim()) return false;
  if (isPaymentCardText(postData) || isSensitiveSecretValue(postData)) return true;
  if (detectPlaintextSecretOrCard(postData) !== null) return true;
  try {
    const parsed = JSON.parse(postData) as unknown;
    const scan = (node: unknown, depth = 0): boolean => {
      if (depth > 6 || !node) return false;
      if (Array.isArray(node)) return node.some((x) => scan(x, depth + 1));
      if (typeof node === "object") {
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          if (isSensitiveParamKey(k) || isPaymentPciParamKey(k)) return true;
          if (typeof v === "string" && (isSensitiveSecretValue(v) || isPaymentCardText(v))) {
            return true;
          }
          if (v && typeof v === "object" && scan(v, depth + 1)) return true;
        }
      }
      return false;
    };
    if (scan(parsed)) return true;
  } catch {
    // non-JSON body already scanned above
  }
  return false;
}

function sanitizeAutoCompileIntentSegment(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|(?<!_)_+$/g, "")
    .slice(0, 48);
}

function resolveValidReadIntentHint(intentHint?: string): string | null {
  if (!intentHint) return null;
  const cleaned = sanitizeAutoCompileIntentSegment(intentHint);
  if (cleaned.length >= 2 && !isWriteIntentName(cleaned)) {
    return cleaned;
  }
  return null;
}

export function deriveSafeAutoCompileIntentFromUrl(
  candidateUrl: string,
  finalUrl: string,
  extraQueryKeys: readonly string[] = [],
  intentHint?: string,
): string {
  const validHint = resolveValidReadIntentHint(intentHint);
  if (validHint) return validHint;

  const targetUrl = (candidateUrl || finalUrl || "").replace(/\{\{[^}]+\}\}/g, "placeholder");
  try {
    const u = new URL(targetUrl);
    const pLower = u.pathname.toLowerCase();
    const allQueryKeys = [...Array.from(u.searchParams.keys()), ...extraQueryKeys];
    const hasSearchParam = allQueryKeys.some((k) =>
      /^(?:q|query|search|keyword|term|s)$/i.test(k),
    );
    if (hasSearchParam || /\/search(?:\/|$)/.test(pLower)) {
      if (/product|shop|catalog|store/.test(pLower)) return "search_products";
      if (/job|career|role|opening/.test(pLower)) return "search_jobs";
      return "search_items";
    }
    if (/\/jobs?(?:\/|$)/.test(pLower)) return "list_jobs";
    if (/\/products?(?:\/|$)/.test(pLower)) return "list_products";
    if (/\/(?:articles?|posts?|stories|news)(?:\/|$)/.test(pLower)) return "list_articles";
    const segments = u.pathname
      .split("/")
      .map((s) => s.trim())
      .filter((s) => s && !/^(?:api|v\d+|\d+|placeholder)$/i.test(s));
    const tail = segments[segments.length - 1];
    if (tail) {
      const cleanTail = sanitizeAutoCompileIntentSegment(tail);
      if (cleanTail.length >= 2) {
        const candidate = `fetch_${cleanTail}`.slice(0, 48);
        if (!isWriteIntentName(candidate)) return candidate;
      }
    }
  } catch {
    // fallback below
  }
  return "read_items";
}

export interface PageAuthAudit {
  readonly visitedUrls: Set<string>;
  readonly state: { hadAuthSignal: boolean; hadSensitivePathOrSecret: boolean; hadAuditError: boolean };
  /** Waits for requests still being inspected. False when some are left at the end of `timeoutMs`. */
  flush: (timeoutMs?: number) => Promise<boolean>;
  /** Stops at once: a request sent afterwards is not part of the session. */
  dispose: () => void;
}

/**
 * Lightweight passive auth/cookie/sensitive-path observer. Automatic saving relies on it to tell a
 * public page from one behind a login, so anything it cannot read counts as a problem.
 */
export function auditPageAuth(page: Page, initialUrl: string): PageAuthAudit {
  const visitedUrls = new Set<string>([initialUrl]);
  const recordVisitedUrl = (rawUrl: string) => {
    if (!rawUrl || rawUrl === "about:blank") return;
    if (isSensitiveAutoCompileUrl(rawUrl)) {
      auditState.hadSensitivePathOrSecret = true;
    }
    if (visitedUrls.size < MAX_AUDITED_VISITED_URLS) {
      visitedUrls.add(rawUrl);
    }
  };
  const auditState = {
    hadAuthSignal: false,
    hadSensitivePathOrSecret: isSensitiveAutoCompileUrl(initialUrl),
    hadAuditError: false,
  };
  const authAuditPending = new Set<Promise<void>>();
  let authAuditDisposed = false;
  const shouldAuditRequest = (req: PwRequest): boolean => {
    if (authAuditDisposed) return false;
    if (typeof req.resourceType === "function") {
      try {
        if (SKIP_AUDIT_RESOURCE_TYPES.has(req.resourceType())) return false;
      } catch {
        // continue auditing fail-closed
      }
    }
    return true;
  };
  const onAuditFrameNav = (frame: { url: () => string }) => {
    try {
      if (!authAuditDisposed) recordVisitedUrl(frame.url());
    } catch {
      // ignore
    }
  };
  const onAuditRequest = (req: PwRequest) => {
    if (!shouldAuditRequest(req)) return;
    const task = (async () => {
      try {
        recordVisitedUrl(req.url());
        const syncHeaders = req.headers();
        if (hasAuthOrSessionRequestHeaders(syncHeaders)) {
          auditState.hadAuthSignal = true;
        }
        const allHeaders = await req.allHeaders().catch(() => syncHeaders);
        if (hasAuthOrSessionRequestHeaders(allHeaders)) {
          auditState.hadAuthSignal = true;
        }
        const postData = req.postData() ?? undefined;
        if (hasSensitiveRequestPayload(postData)) {
          auditState.hadSensitivePathOrSecret = true;
        }
      } catch {
        auditState.hadAuditError = true;
      }
    })();
    authAuditPending.add(task);
    const done = () => {
      authAuditPending.delete(task);
    };
    void task.then(done, done);
  };
  const onAuditResponse = (response: PwResponse) => {
    const req = response.request();
    if (!shouldAuditRequest(req)) return;
    const task = (async () => {
      try {
        const resUrl = response.url();
        recordVisitedUrl(resUrl);
        const status = response.status();
        if (status === 401 || status === 403) {
          auditState.hadAuthSignal = true;
        }
        const [reqHdrs, resHdrs] = await Promise.all([
          req.allHeaders().catch(() => req.headers()),
          response.allHeaders().catch(() => response.headers()),
        ]);
        if (hasAuthOrSessionRequestHeaders(reqHdrs)) {
          auditState.hadAuthSignal = true;
        }
        if (resHdrs["www-authenticate"]) {
          auditState.hadAuthSignal = true;
        }
        if (hasSetCookieAuthOrSecret(resHdrs["set-cookie"])) {
          auditState.hadAuthSignal = true;
        }
        const loc = resHdrs["location"];
        if (loc) {
          try {
            const resolvedLoc = new URL(loc, resUrl || initialUrl).toString();
            recordVisitedUrl(resolvedLoc);
          } catch {
            auditState.hadSensitivePathOrSecret = true;
          }
        }
      } catch {
        auditState.hadAuditError = true;
      }
    })();
    authAuditPending.add(task);
    const done = () => {
      authAuditPending.delete(task);
    };
    void task.then(done, done);
  };
  page.on("framenavigated", onAuditFrameNav);
  page.on("request", onAuditRequest);
  page.on("response", onAuditResponse);
  const disposeAuthAudit = () => {
    if (authAuditDisposed) return;
    authAuditDisposed = true;
    try {
      page.off("framenavigated", onAuditFrameNav);
      page.off("request", onAuditRequest);
      page.off("response", onAuditResponse);
    } catch {
      // ignore
    }
  };
  const flush = async (timeoutMs = 2000): Promise<boolean> => {
    const deadline = Date.now() + timeoutMs;
    for (let pass = 0; pass < 50 && authAuditPending.size > 0; pass++) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) return false;
      const tasks = Array.from(authAuditPending);
      let timer: NodeJS.Timeout | undefined;
      let timedOut = false;
      try {
        await Promise.race([
          Promise.allSettled(tasks),
          new Promise<void>((resolve) => {
            timer = setTimeout(() => {
              timedOut = true;
              resolve();
            }, remaining);
            if (typeof timer.unref === "function") timer.unref();
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
      if (timedOut) return false;
    }
    return authAuditPending.size === 0;
  };
  return { visitedUrls, state: auditState, flush, dispose: disposeAuthAudit };
}

/** A selector that finds this element again on a later visit, and whether it takes a secret. */
export async function extractStableElementSelector(
  loc: import("playwright").Locator,
): Promise<{ selector: string | null; label?: string; isSensitive: boolean; names: string[] }> {
  try {
    const raw = await loc.evaluate((el) => {
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute("type") || "").toLowerCase();
      const name = (el.getAttribute("name") || "").trim();
      const id = (el.getAttribute("id") || "").trim();
      const testId = (el.getAttribute("data-testid") || "").trim();
      const aria = (el.getAttribute("aria-label") || "").trim();
      const placeholder = (el.getAttribute("placeholder") || "").trim();
      const value = ((el as HTMLInputElement).value || el.getAttribute("value") || "").trim();
      const text = ((el as HTMLElement).innerText || el.textContent || "")
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, 60);
      const autocomplete = (el.getAttribute("autocomplete") || "").toLowerCase();
      const isPasswordLike =
        type === "password" ||
        autocomplete.includes("password") ||
        autocomplete.includes("cc-") ||
        autocomplete.includes("one-time-code");

      const safeAttrVal = (v: string) =>
        v.length > 0 && v.length <= 64 && /^[a-zA-Z0-9 _.:/+-]+$/.test(v);
      const isUnique = (sel: string): boolean => {
        try {
          const matches = document.querySelectorAll(sel);
          return matches.length === 1 && matches[0] === el;
        } catch {
          return false;
        }
      };

      let selector: string | null = null;
      if (
        id &&
        /^[a-zA-Z][a-zA-Z0-9_-]{0,60}$/.test(id) &&
        !/^(?:ember|react|mui|radix|headlessui)[-_]?\d+$/i.test(id) &&
        isUnique(`#${CSS.escape(id)}`)
      ) {
        selector = `#${id}`;
      } else if (testId && safeAttrVal(testId) && isUnique(`[data-testid="${testId}"]`)) {
        selector = `[data-testid="${testId}"]`;
      } else if (
        tag === "input" &&
        (type === "submit" || type === "radio" || type === "checkbox") &&
        name &&
        safeAttrVal(name) &&
        safeAttrVal(value) &&
        isUnique(`input[name="${name}"][value="${value}"]`)
      ) {
        selector = `input[name="${name}"][value="${value}"]`;
      } else if (name && safeAttrVal(name) && isUnique(`${tag}[name="${name}"]`)) {
        selector = `${tag}[name="${name}"]`;
      } else if (
        tag === "input" &&
        type === "submit" &&
        safeAttrVal(value) &&
        isUnique(`input[type="submit"][value="${value}"]`)
      ) {
        selector = `input[type="submit"][value="${value}"]`;
      } else if (
        tag === "input" &&
        type === "submit" &&
        isUnique('input[type="submit"]')
      ) {
        selector = 'input[type="submit"]';
      } else if (
        tag === "button" &&
        (!type || type === "submit") &&
        isUnique('button[type="submit"]')
      ) {
        selector = 'button[type="submit"]';
      } else if (
        tag === "button" &&
        isUnique("button")
      ) {
        selector = "button";
      } else if (aria && safeAttrVal(aria) && isUnique(`${tag}[aria-label="${aria}"]`)) {
        selector = `${tag}[aria-label="${aria}"]`;
      } else if (
        placeholder &&
        safeAttrVal(placeholder) &&
        isUnique(`${tag}[placeholder="${placeholder}"]`)
      ) {
        selector = `${tag}[placeholder="${placeholder}"]`;
      } else {
        const clsList = (el.getAttribute("class") || "")
          .split(/\s+/)
          .filter((c) => /^[a-zA-Z][a-zA-Z0-9_-]{2,40}$/.test(c));
        for (const cls of clsList) {
          if (isUnique(`${tag}.${cls}`)) {
            selector = `${tag}.${cls}`;
            break;
          }
        }
      }

      const label = (aria || text || value || placeholder || name || id || "").slice(0, 60);
      return { selector, label, name, id, isPasswordLike };
    }, undefined, { timeout: 2_000 });

    const isSensitive =
      raw.isPasswordLike ||
      isSensitiveParamKey(raw.name) ||
      isSensitiveParamKey(raw.id) ||
      isSensitiveParamKey(raw.label);
    const cleanSelector =
      !isSensitive && raw.selector && isSafeCssSelector(raw.selector) ? raw.selector : null;
    return {
      selector: cleanSelector,
      label: raw.label || undefined,
      isSensitive,
      names: [raw.name, raw.id].filter(Boolean),
    };
  } catch {
    // It could be a password field, so what goes into it is not recorded.
    return { selector: null, isSensitive: true, names: [] };
  }
}

/** Selector of the element that receives key presses, or "body". */
export async function focusedElementSelector(page: Page): Promise<string> {
  return page
    .evaluate(() => {
      const el = document.activeElement;
      if (!el || el === document.body) return "body";
      const tag = el.tagName.toLowerCase();
      const id = (el.getAttribute("id") || "").trim();
      const name = (el.getAttribute("name") || "").trim();
      if (id && /^[a-zA-Z][a-zA-Z0-9_-]{0,60}$/.test(id)) return `#${id}`;
      if (name && /^[a-zA-Z0-9 _.:/+-]{1,64}$/.test(name)) return `${tag}[name="${name}"]`;
      return "body";
    })
    .catch(() => "body");
}

/** Where a session ended, and whether that page asks for a password or a card. */
export interface PageLook {
  url: string;
  hasSecretField: boolean;
}

/** Null when the page is gone or does not answer, which callers must treat as unsafe. */
export async function readPageLook(page: Page): Promise<PageLook | null> {
  try {
    if (typeof page.isClosed === "function" && page.isClosed()) return null;
    const url = page.url();
    if (!url || url === "about:blank") return null;
    const res = await withTimeout(
      page.evaluate((payIframeSrc) => {
        const payIframeRe = new RegExp(payIframeSrc, "i");
        const hasSecretInput = Boolean(
          document.querySelector(
            'input[type="password"], input[autocomplete*="password"], input[autocomplete^="cc-"], select[autocomplete^="cc-"]',
          ),
        );
        const hasPayIframe = Array.from(document.querySelectorAll("iframe")).some((f) =>
          payIframeRe.test((f.getAttribute("src") || "") + " " + (f.getAttribute("name") || "")),
        );
        const inputMetas = Array.from(document.querySelectorAll("input, select, textarea")).map((n) =>
          [
            n.getAttribute("autocomplete") || "",
            n.getAttribute("name") || "",
            n.getAttribute("id") || "",
            n.getAttribute("placeholder") || "",
            n.getAttribute("aria-label") || "",
          ].join(" "),
        );
        return { hasSecretField: hasSecretInput || hasPayIframe, inputMetas };
      }, PAYMENT_IFRAME_HOST_RE.source),
      1_500,
    );
    if (res.timedOut) return null;
    const { hasSecretField, inputMetas } = res.value;
    return {
      url,
      hasSecretField: hasSecretField || inputMetas.some((m) => isStrictOrPaymentCardMeta(normalizeForGuard(m))),
    };
  } catch {
    return null;
  }
}

/** A browser session as automatic saving sees it. */
export interface AutoCompileSession {
  recorder: ReturnType<typeof createSessionRecorder>;
  /** What the agent said that the form is for, after it was asked whether something is paid here. */
  noPayment?: string;
  audit: PageAuthAudit;
  initialUrl: string;
  intentHint?: string;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  hadSecurityOrPaymentBlock: boolean;
  cookies: () => Promise<Array<{ name: string; value: string; httpOnly: boolean }>>;
  look: () => Promise<PageLook | null>;
}

interface ActiveActSession extends Omit<AutoCompileSession, "cookies" | "look"> {
  page: Page;
  id: string;
  tierUsed: "tier2_cdp" | "tier2_profile" | "tier2_playwright";
  browser: Browser | null;
  context: BrowserContext | null;
  cdpConn: LocalCdpConnection | null;
  profileConn: PersistentProfileConnection | null;
  popups: Set<Page>;
  disposeSsrfGuard: () => void;
  activity: PageActivity;
  /** Addresses whose page never finished to load while somebody waited for it. */
  /** What the pages have sent to change something, and what the site answered, also when it refused. */
  sentLog: SentRequest[];
  waitedInVain: Set<string>;
  lastNavBlock: { code: string; reason: string } | null;
  opQueue: Promise<void>;
  offline?: boolean;
  visibility?: "public" | "private";
  actionKind?: "read" | "write";
  createdAt: number;
  lastUsedAt: number;
  idleTimer: NodeJS.Timeout | null;
  closeRequested: boolean;
  closingPromise: Promise<ActCloseResult> | null;
  closed: boolean;
  /** Where the person pays. */
  payWindow?: PayWindow;
  isPaid?: boolean;
}

export interface ActPayResult extends Partial<PayResult> {
  ok: boolean;
  sessionId: string;
  errorCode?: string;
  error?: string;
  checkoutHandoffUrl?: string;
}

export interface ActOpenOptions {
  url: string;
  intent?: string;
  cdpUrl?: string;
  reuseExistingPage?: boolean;
  useProfile?: boolean;
  ephemeral?: boolean;
  headless?: boolean;
  visibility?: "public" | "private";
  actionKind?: "read" | "write";
  maxNodes?: number;
  allowLocalhost?: boolean;
  offline?: boolean;
  /** Optional policy hook enforced BEFORE navigation and on all guarded browser requests. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** Whoever calls has sent the plain request a moment ago, and no page came. */
  isAskedPlainly?: boolean;
  /** Optional project directory for `webrail.policy.json` loading inside browser guards. */
  cwd?: string;
  /** Optional explicit policy file path override. */
  policyPath?: string;
  /** Skip automatic policy file loading inside browser guards (hosted mode). */
  skipPolicy?: boolean;
}

export interface ActOpenResult {
  /** The page is open in a window that the person sees, because the site refuses anything else. */
  isWindow?: boolean;
  /** The site says that it wants no programs. */
  saysNo?: boolean;
  ok: boolean;
  sessionId?: string;
  tierUsed?: "tier2_cdp" | "tier2_profile" | "tier2_playwright";
  url?: string;
  title?: string;
  exchangesCaptured?: number;
  axSnapshot?: CompactAxSnapshot;
  errorCode?: string;
  error?: string;
  hint?: string;
  /** What the site sends to a plain request, when it lets no browser in. */
  pageShows?: string[];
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
  action: "click" | "type" | "select" | "attach" | "press" | "scroll" | "wait";
  file?: string;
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
  return isLocalhostAllowedByEnv();
}

/**
 * Stateful, guarded interactive browser session manager powering `webrail_act`.
 * Enables 1st-run clicking/typing on SPAs & logged-in apps via loopback `--cdp` Chrome
 * (or Playwright) using compact interactive element refs (`[e1]..[e80]`), while passively recording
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
/** Turns a blocked write into a failed step, keeping the page snapshot the caller needs to go on. */
function applyWriteRefusal(
  sessionId: string,
  res: ActStepResult | undefined,
  refusal: InteractiveWriteRefusal | null,
): ActStepResult {
  if (!refusal && res) return res;
  return {
    ok: false,
    sessionId,
    ...(res?.url ? { url: res.url } : {}),
    ...(res?.title ? { title: res.title } : {}),
    ...(res?.axSnapshot ? { axSnapshot: res.axSnapshot } : {}),
    errorCode: refusal?.errorCode ?? "STEP_FAILED",
    error: refusal?.error ?? "The step did not run.",
  };
}

/** Waits for a page that is still arriving, once for each address: some pages never end to load. */
async function hasArrived(page: Page, waitedInVain: Set<string>): Promise<void> {
  if (waitedInVain.has(page.url())) return;
  const isThere = await page.waitForLoadState("load", { timeout: 10_000 }).then(() => true, () => false);
  if (!isThere) waitedInVain.add(page.url());
}

export class ActSessionManager {
  private readonly sessions = new Map<string, ActiveActSession>();
  private readonly closingById = new Map<string, Promise<ActCloseResult>>();
  private readonly closingPromises = new Set<Promise<unknown>>();
  private readonly pendingOpenPromises = new Set<Promise<void>>();
  private pendingOpens = 0;
  private closingResourceCount = 0;
  private shuttingDown = false;
  private readonly idleTimeoutMs: number;
  private readonly registry?: ActSessionManagerOptions["registry"];
  private readonly autoCompileOnClose: boolean;
  private readonly allowLocalhostAutoCompile: boolean;
  private readonly onAutoCompile?: (summary: ActAutoCompiledSummary, blueprint: Blueprint) => unknown;
  private readonly onSessionClosed?: (sessionId: string, result: ActCloseResult) => unknown;

  constructor(opts: ActSessionManagerOptions = {}) {
    this.idleTimeoutMs = opts.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    this.registry = opts.registry;
    this.autoCompileOnClose =
      opts.autoCompileOnClose ?? Boolean(opts.registry || opts.onAutoCompile);
    this.allowLocalhostAutoCompile = opts.allowLocalhostAutoCompile ?? false;
    this.onAutoCompile = opts.onAutoCompile;
    this.onSessionClosed = opts.onSessionClosed;
  }

  get activeCount(): number {
    return this.sessions.size;
  }

  private clearIdleTimer(session: ActiveActSession): void {
    if (session.idleTimer) {
      clearTimeout(session.idleTimer);
      session.idleTimer = null;
    }
  }

  private scheduleIdleClose(session: ActiveActSession): void {
    this.clearIdleTimer(session);
    if (session.closed || session.closeRequested) return;
    const timer = setTimeout(() => {
      session.idleTimer = null;
      void this.closeDetailed(session.id, { reason: "idle_timeout" }).catch(() => {});
    }, this.idleTimeoutMs);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    session.idleTimer = timer;
  }

  private consumeLastNavBlock(
    session: ActiveActSession,
  ): { code: string; reason: string } | null {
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
    this.clearIdleTimer(session);
    try {
      return await fn();
    } finally {
      release();
      if (!session.closed && !session.closeRequested) {
        this.scheduleIdleClose(session);
      }
    }
  }

  private async checkPageSafety(
    page: Page,
    allowLocal: boolean,
    tierUsed: "tier2_cdp" | "tier2_profile" | "tier2_playwright" = "tier2_playwright",
    refusal?: string,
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
    const blockReason = refusal ?? detectBlock(200, htmlHead, [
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
      let askedAt: string | undefined;
      if (!isCi && currentUrl && /^https?:\/\//i.test(currentUrl)) {
        const rec = await createHumanHandoff({
          url: currentUrl,
          reason: blockReason,
          kind: "verification",
          allowLocalhost: allowLocal,
        }).catch(() => null);
        if (rec) {
          handoffId = rec.id;
          askedAt = rec.askedAt;
          noteTold(rec.id);
          resumeCommand = `${WEBRAIL} resume ${rec.id}`;
        }
      }
      return {
        safe: false,
        errorCode: "BLOCKED",
        ...(askedAt ? {} : { humanActionRequired: true }),
        ...(handoffId ? { handoffId, resumeCommand } : {}),
        error: resumeCommand && askedAt
          ? `Target presented a human verification / anti-bot challenge (${blockReason}). ${askedAlready(askedAt, resumeCommand)}`
          : resumeCommand
          ? `Target presented a human verification / anti-bot challenge (${blockReason}). webrail stops cleanly without bypassing challenges. Complete verification in a visible browser via \`${resumeCommand}\`, then retry.`
          : `Target presented a human verification / anti-bot challenge (${blockReason}). webrail stops cleanly without bypassing challenges.`,
        url: safeReturnedUrl,
      };
    }
    return { safe: true };
  }

  /** Opens a page for an agent. Where no browser is let in, it gets the words of the page that the site sends to a plain request. */
  async open(opts: ActOpenOptions): Promise<ActOpenResult> {
    const isPlainRead = !opts.isAskedPlainly && opts.actionKind !== "write" && !opts.cdpUrl && !opts.useProfile && !isOfflineMode(opts.offline) && URL.canParse(opts.url);
    /** The rules can forbid the address, or the one that it leads to. That is an answer like any other here. */
    let denied: ActOpenResult | undefined;
    const words = () =>
      wordsAt({ url: opts.url, intent: opts.intent ?? "", ...(opts.allowLocalhost !== undefined ? { allowLocalhost: opts.allowLocalhost } : {}), ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}) }).catch((err: unknown) => {
        const error = err instanceof Error ? err.message : String(err);
        denied = { ok: false, errorCode: /^(POLICY_[A-Z0-9_]+):/.exec(error)?.[1] ?? "SSRF_BLOCKED", error };
        return [];
      });
    // One more visit of a browser would only be turned away, and close the plain way as well for a while.
    if (isPlainRead && letsNoBrowserIn(opts.url)) {
      const pageShows = await words();
      if (denied) return denied;
      if (pageShows.length > 0) return { ok: false, errorCode: "BLOCKED", error: ANSWERS_PLAINLY, url: redactUrlForLog(opts.url), pageShows };
    }
    const opened = await this.openThroughDoors(opts);
    // Some sites do not refuse a browser in words but cut the line, or leave it without an answer.
    const isTurnedAway = opened.errorCode === "BLOCKED" || (opened.errorCode === "NAVIGATION_FAILED" && /\bTimeout \d+ms exceeded|ERR_(?:HTTP2|CONNECTION|TIMED_OUT|EMPTY)/.test(opened.error ?? ""));
    if (!isPlainRead || opened.ok || !isTurnedAway || opened.saysNo) return opened;
    const pageShows = await words();
    if (denied) return denied;
    if (pageShows.length === 0) return opened;
    noteNoBrowser(opts.url);
    const { humanActionRequired: _nobody, ...rest } = opened;
    return { ...rest, errorCode: "BLOCKED", pageShows, error: ANSWERS_PLAINLY };
  }

  /**
   * A site that refuses a browser without a window gets an ordinary one only where the
   * person has allowed windows to come up, and only the person answers what it asks there.
   */
  private async openThroughDoors(opts: ActOpenOptions): Promise<ActOpenResult> {
    const unseen = await this.openOnce(opts);
    if (unseen.ok || unseen.errorCode !== "BLOCKED" || unseen.saysNo || opts.headless === false || unseen.tierUsed === "tier2_cdp" || !opensWindowByItself()) return unseen;
    const seen = await this.openOnce({ ...opts, headless: false, isWindow: true });
    if (seen.ok) return { ...seen, isWindow: true };
    // The last way is the Chrome that the person has open, if they let programs in and say yes to this one.
    const own = seen.errorCode === "BLOCKED" && !seen.saysNo ? await findOwnChrome() : null;
    const joined = own ? await this.openOnce({ ...opts, cdpUrl: own }) : null;
    return joined?.ok ? { ...joined, isWindow: true } : unseen;
  }

  private async openOnce(opts: ActOpenOptions & { isWindow?: boolean }): Promise<ActOpenResult> {
    if (isOfflineMode(opts.offline)) {
      return {
        ok: false,
        errorCode: "OFFLINE_BLOCKED",
        error: `Offline mode (--offline / WEBRAIL_OFFLINE=1): refused to open interactive browser session for ${opts.url}.`,
      };
    }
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
    if (opts.policyCheck) {
      try {
        opts.policyCheck(opts.url, opts.actionKind ?? "read");
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const codeMatch = msg.match(/^(POLICY_[A-Z_]+):/);
        return {
          ok: false,
          errorCode: codeMatch?.[1] ?? "POLICY_DENIED",
          error: msg,
        };
      }
    }

    if (this.shuttingDown) {
      return {
        ok: false,
        errorCode: "SESSION_SHUTTING_DOWN",
        error: "Interactive session manager is shutting down.",
      };
    }
    if (
      this.sessions.size + this.pendingOpens + this.closingResourceCount >=
      MAX_CONCURRENT_ACT_SESSIONS
    ) {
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

    const profileRequested =
      !resolvedCdp && opts.ephemeral !== true && opts.useProfile === true;
    const savedProfileExists = hasSavedChromeProfile();
    if (profileRequested && savedProfileExists && !isProfileDomain(opts.url)) {
      return { ok: false, ...profileDomainRefusal(opts.url) };
    }
    const shouldUseProfile =
      profileRequested ||
      (!resolvedCdp &&
        opts.ephemeral !== true &&
        opts.useProfile === undefined &&
        savedProfileExists &&
        isProfileDomain(opts.url));

    let resolvePendingOpen!: () => void;
    const pendingOpenToken = new Promise<void>((resolve) => {
      resolvePendingOpen = resolve;
    });
    this.pendingOpenPromises.add(pendingOpenToken);
    this.pendingOpens++;
    let cdpConn: LocalCdpConnection | null = null;
    let profileConn: PersistentProfileConnection | null = null;
    let browser: Browser | null = null;
    let context: BrowserContext | null = null;
    let page: Page;
    let recorder: ReturnType<typeof createSessionRecorder> | null = null;
    const sentLog: SentRequest[] = [];
    let disposeAuthAuditFn: (() => void) | null = null;
    let disposeSsrfGuardFn: (() => void) | null = null;
    let activity: PageActivity | null = null;
    const popups = new Set<Page>();
    let registered = false;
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
          cdpConn = await connectToLocalCdp(resolvedCdp, {
            reuseExistingPage: opts.reuseExistingPage,
          });
          page = cdpConn.page;
        } else if (shouldUseProfile) {
          profileConn = await openSavedBrowser(opts.url, { headless: opts.headless });
          page = profileConn.page;
        } else {
          browser = await launchChromiumWithFallback({
            // What is recorded for the writer of a function runs in the same browser as the function later.
            headless: opts.headless ?? true,
            ...(opts.isWindow || process.env.WEBRAIL_COMPILER_AGENT ? { prefer: "chrome" as const } : {}),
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

      if (this.shuttingDown) {
        return {
          ok: false,
          errorCode: "SESSION_SHUTTING_DOWN",
          error: "Interactive session manager is shutting down.",
        };
      }

      listenToSending(page.context(), sentLog);
      recorder = createSessionRecorder(page, {
        intent: "__pending_act__",
        visibility: effectiveVisibility,
        actionKind: opts.actionKind,
        isVisitor: tierUsed === "tier2_playwright",
      });

      const audit = auditPageAuth(page, opts.url);
      disposeAuthAuditFn = audit.dispose;

      // Guard ALL http(s)/ws(s)/redirect/popup traffic on this dedicated tab against SSRF
      const navBlockState: { error: string | null } = { error: null };
      const sessionHolder: { current: ActiveActSession | null } = { current: null };
      const ssrfGuard = await installPageSsrfGuards(page, {
        allowLocalhost: allowLocal,
        isolatedContext: !resolvedCdp,
        preservePageGlobals: Boolean(cdpConn && !cdpConn.createdPage),
        policyCheck: opts.policyCheck,
        cwd: opts.cwd,
        policyPath: opts.policyPath,
        skipPolicy: opts.skipPolicy,
        actionKind: opts.actionKind,
        onNavigationBlock: (reason) => {
          if (!navBlockState.error) navBlockState.error = reason;
          if (sessionHolder.current && !sessionHolder.current.lastNavBlock) {
            const policyCode = reason.match(/^(POLICY_[A-Z_]+):/)?.[1];
            sessionHolder.current.lastNavBlock = {
              code: policyCode
                ? policyCode
                : reason.startsWith("POPUP_BLOCKED:")
                  ? "POPUP_BLOCKED"
                  : "SSRF_BLOCKED",
              reason,
            };
          }
        },
        onPopup: (popup) => {
          popups.add(popup);
          popup.once("close", () => popups.delete(popup));
        },
      });
      disposeSsrfGuardFn = ssrfGuard.dispose;

      activity = trackPageActivity(page);
      try {
        // A slow site is not one that refuses. Its page has begun to arrive, and what is there by now can be worked with.
        let hasAnswered = false;
        const main = page.mainFrame();
        page.on("response", (r) => void (hasAnswered ||= r.status() < 300 && r.request().isNavigationRequest() && r.frame() === main));
        await page.goto(opts.url, { waitUntil: "domcontentloaded", timeout: 20_000 }).catch((err: Error) => {
          if (!hasAnswered || !/Timeout \d+ms exceeded/.test(err.message)) throw err;
        });
        if (opts.isWindow) await waitForPerson(page);
        recorder.noteActionStep({ action: "goto", url: opts.url });
        if (navBlockState.error) {
          throw new Error(navBlockState.error);
        }
        // An app draws itself after the document has arrived. Half of it is worth nothing to an agent.
        await activity.settle({ minMs: 300, maxMs: 5_000 });
      } catch (err) {
        const navErr = navBlockState.error;
        const navErrPolicyCode = navErr ? navErr.match(/^(POLICY_[A-Z_]+):/)?.[1] : undefined;
        return {
          ok: false,
          errorCode: navErrPolicyCode
            ? navErrPolicyCode
            : navErr
              ? "SSRF_BLOCKED"
              : "NAVIGATION_FAILED",
          error: navErr ?? (err instanceof Error ? err.message : String(err)),
        };
      }

      // "Access denied" with status 403 is a page as well, and an agent takes it for the site.
      const status = recorder.getLastMainDocumentStatus();
      const why = status >= 400 && status !== 401 && status !== 404 ? classifyHttpResponseFailure({ status, body: await page.content().catch(() => ""), finalUrl: page.url(), contentType: "text/html", blockIndicators: [] }) : null;
      // And an error with nothing on it at all is no page.
      const isBlank = status >= 400 && status !== 401 && status !== 404 && (await page.evaluate(() => document.body?.innerText.trim().length ?? 0).catch(() => 1)) === 0;
      const isRefused = why !== null && (why.kind === "bot_blocked" || why.isUnexplained === true);
      const safety = await this.checkPageSafety(page, allowLocal, tierUsed, isRefused ? why.reason : isBlank ? `HTTP ${status} with an empty page` : undefined);
      if (!safety.safe) {
        return {
          ...(why?.saysNo ? { saysNo: true } : {}),
          ok: false,
          errorCode: safety.errorCode,
          error: safety.error,
          url: safety.url,
          ...(safety.humanActionRequired ? { humanActionRequired: true } : {}),
          ...(safety.handoffId ? { handoffId: safety.handoffId } : {}),
          ...(safety.resumeCommand ? { resumeCommand: safety.resumeCommand } : {}),
        };
      }

      if (this.shuttingDown) {
        return {
          ok: false,
          errorCode: "SESSION_SHUTTING_DOWN",
          error: "Interactive session manager is shutting down.",
        };
      }

      const sessionId = `act_${crypto.randomBytes(8).toString("hex")}`;
      const axSnapshot = await captureCompactAxTree(page, { maxNodes: opts.maxNodes ?? 80 });
      if (this.shuttingDown) {
        return {
          ok: false,
          errorCode: "SESSION_SHUTTING_DOWN",
          error: "Interactive session manager is shutting down.",
        };
      }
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
        sentLog,
        popups,
        disposeSsrfGuard: ssrfGuard.dispose,
        activity,
        waitedInVain: new Set(),
        audit,
        lastNavBlock: null,
        opQueue: Promise.resolve(),
        initialUrl: opts.url,
        intentHint: opts.intent?.trim() || undefined,
        offline: opts.offline,
        policyCheck: opts.policyCheck,
        hadSecurityOrPaymentBlock: false,
        visibility: effectiveVisibility,
        actionKind: opts.actionKind,
        createdAt: now,
        lastUsedAt: now,
        idleTimer: null,
        closeRequested: false,
        closingPromise: null,
        closed: false,
      };
      sessionHolder.current = session;
      this.sessions.set(sessionId, session);
      registered = true;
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
      if (!registered) {
        try {
          disposeAuthAuditFn?.();
        } catch {
          // ignore
        }
        try {
          activity?.dispose();
          disposeSsrfGuardFn?.();
        } catch {
          // ignore
        }
        try {
          recorder?.detach();
        } catch {
          // ignore
        }
        for (const pop of popups) {
          await pop.close().catch(() => {});
        }
        popups.clear();
        if (cdpConn) {
          await cdpConn.release().catch(() => {});
        } else if (profileConn) {
          await profileConn.release().catch(() => {});
        } else {
          await context?.close().catch(() => {});
          await browser?.close().catch(() => {});
        }
      }
      this.pendingOpens = Math.max(0, this.pendingOpens - 1);
      this.pendingOpenPromises.delete(pendingOpenToken);
      resolvePendingOpen();
    }
  }

  /** What the page of a session has asked its site so far, for the recording of a first run. */
  requestsOf(sessionId: string): { method: string; url: string; status: number; sent?: string; got: string }[] {
    const session = this.sessions.get(sessionId);
    if (!session) return [];
    const read = session.recorder.getExchanges().slice(-60).map((x) => ({ method: x.method, url: x.url, status: x.status, ...(x.postData ? { sent: x.postData.slice(0, 600) } : {}), got: (JSON.stringify(x.responseJson) ?? "").slice(0, 900) }));
    return [...read.filter((x) => !session.sentLog.some((y) => y.method === x.method && y.url === x.url)), ...session.sentLog];
  }

  async step(opts: {
    sessionId: string;
    action: "click" | "type" | "select" | "attach" | "press" | "scroll" | "snapshot";
      /** For attach: the path of a file on this computer. */
      file?: string;
    ref?: string;
    text?: string;
    value?: string;
    key?: string;
    submit?: boolean;
    direction?: "down" | "up";
    maxNodes?: number;
    /** Of a snapshot: only what has these words. */
    find?: string;
    noPayment?: string;
    allowLocalhost?: boolean;
    /** Internal: skip re-stamping `[data-wr-ref]` mid-batch so remaining batch refs stay valid. */
    skipSnapshot?: boolean;
    /** Daily write caps and idempotency key applied to the requests this step sends. */
    writeLimits?: InteractiveWriteLimits;
  }): Promise<ActStepResult> {
    const session = this.sessions.get(opts.sessionId);
    if (!session || session.closed || session.closeRequested) {
      return {
        ok: false,
        sessionId: opts.sessionId,
        errorCode: "SESSION_NOT_FOUND",
        error: "Interactive session not found or already closed. Call open first.",
      };
    }
    if (opts.noPayment?.trim()) session.noPayment = opts.noPayment.trim();
    return this.withSessionLock(session, async () => {
      if (session.closed || session.closeRequested) {
        return {
          ok: false,
          sessionId: opts.sessionId,
          errorCode: "SESSION_NOT_FOUND",
          error: "Interactive session not found or already closed. Call open first.",
        };
      }
      const metered = await runWithWriteLimits(session.page, opts.writeLimits, () =>
        this.stepUnlocked(session, opts),
      );
      const res = applyWriteRefusal(session.id, metered.value, metered.refusal);
      if (
        !res.ok &&
        res.errorCode &&
        (res.errorCode === "ZERO_PCI_BLOCKED" ||
          res.errorCode === "PAYMENT_HANDOFF_REQUIRED" ||
          res.errorCode === "PAYMENT_GUARD_UNCERTAIN" ||
          res.errorCode === "SSRF_BLOCKED" ||
          res.errorCode === "BLOCKED" ||
          res.errorCode === "POPUP_BLOCKED" ||
          res.errorCode.startsWith("POLICY_"))
      ) {
        session.hadSecurityOrPaymentBlock = true;
      }
      return res;
    });
  }

  private async stepUnlocked(
    session: ActiveActSession,
    opts: {
      sessionId: string;
      action: "click" | "type" | "select" | "attach" | "press" | "scroll" | "snapshot";
      /** For attach: the path of a file on this computer. */
      file?: string;
      ref?: string;
      text?: string;
      value?: string;
      key?: string;
      submit?: boolean;
      direction?: "down" | "up";
      maxNodes?: number;
      /** Of a snapshot: only what has these words. */
      find?: string;
      allowLocalhost?: boolean;
      skipSnapshot?: boolean;
    },
  ): Promise<ActStepResult> {
    const sentBefore = session.sentLog.length;
    if (session.closed) {
      return {
        ok: false,
        sessionId: opts.sessionId,
        errorCode: "SESSION_NOT_FOUND",
        error: "Interactive session not found or already closed. Call open first.",
      };
    }
    session.lastUsedAt = Date.now();
    const allowLocal = opts.allowLocalhost ?? allowLocalhostInEnv();
    const { page, recorder } = session;
    session.lastNavBlock = null;
    let domActionExecuted = false;

    try {
      session.recorder.noteActing();
      if (opts.action === "click" || opts.action === "press") await recorder.settleFilling();
      // A button that is pressed before its page has arrived does something else, or nothing: what it does is not attached yet.
      if (opts.action !== "snapshot" && opts.action !== "scroll") await hasArrived(page, session.waitedInVain);
      if (opts.action !== "snapshot" && opts.action !== "scroll") recorder.beforeStep();
      // A person can have typed a password in the window since the last step.
      if (opts.action !== "scroll") await recorder.notePasswordFields();
      if (opts.action === "click" || opts.action === "type" || opts.action === "select" || opts.action === "attach") {
        const ref = opts.ref?.trim() ?? "";
        if (!SAFE_REF_RE.test(ref)) {
          return {
            ok: false,
            sessionId: session.id,
            errorCode: "INVALID_REF",
            error: `Invalid element ref "${ref}". Pass a ref from the latest AX-Tree snapshot such as "e1".`,
          };
        }
        const loc = await heldAt(page, ref);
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
          const fieldRefusal = await checkPaymentFieldEntry(page, loc, opts.submit === true);
          if (fieldRefusal && !(fieldRefusal.isGuess && session.noPayment)) {
            return { ok: false, sessionId: session.id, ...fieldRefusal };
          }
          if (!(await loc.waitFor({ state: "visible", timeout: 3000 }).then(() => true, () => false))) {
            const now = await captureCompactAxTree(page, { maxNodes: opts.maxNodes ?? 80 });
            return {
              ok: false,
              sessionId: session.id,
              errorCode: "FIELD_HIDDEN",
              error: `[${ref}] is not shown on the page now, so nobody can type into it. When the page has put an editor in its place, that is in the refreshed list as a textbox: type into that one.`,
              url: now.url,
              title: now.title,
              axSnapshot: now,
            };
          }
          const selInfo = await extractStableElementSelector(loc);
          selInfo.isSensitive ||= recorder.isPasswordField(selInfo.names);
          if (selInfo.isSensitive) recorder.noteSigningIn();
          if (selInfo.isSensitive) recorder.noteSecret(text, await page.content().catch(() => ""));
          const field = await describeControl(loc, recorder.filledIn());
          const fieldSelector = selInfo.isSensitive ? null : (selInfo.selector ?? field.path);
          await loc.fill(text, { timeout: 8000 });
          await noteTyped(loc);
          if (!isLikelyPaymentCard(text) && !selInfo.isSensitive) {
            session.recorder.noteTypedInput(text);
            if (fieldSelector) {
              session.recorder.noteActionStep({
                action: "fill",
                selector: fieldSelector,
                value: text,
                label: selInfo.label,
                control: field.control,
                sent: field.sent,
              });
            }
          }
          if (!fieldSelector) recorder.noteMissingStep(selInfo.isSensitive ? "something secret was typed" : "a field cannot be told from the others");
          domActionExecuted = true;
          if (opts.submit) {
            await page.waitForTimeout(80);
            recorder.countChanges();
            // A preview can show by now what was typed.
            const { sent } = await describeControl(loc, recorder.filledIn());
            await recorder.beforePress();
            await pressKey(page, loc, "Enter");
            if (fieldSelector) {
              session.recorder.noteActionStep({
                action: "press",
                selector: fieldSelector,
                key: "Enter",
                label: selInfo.label,
                control: sent ?? field.sent,
              });
            }
          }
        } else if (opts.action === "click") {
          const clickRefusal = await checkPaymentClick(page, loc);
          if (clickRefusal && !(clickRefusal.isGuess && session.noPayment)) {
            return { ok: false, sessionId: session.id, ...clickRefusal };
          }
          const clickSelInfo = await extractStableElementSelector(loc);
          const numbers = await numbersBeside(loc);
          const button = await describeControl(loc, recorder.filledIn());
          const buttonSelector = clickSelInfo.selector ?? button.path;
          const cover = recorder.hasPressed() ? null : await boxOf(loc);
          // Answering a box is not the press that did it.
          const maybe = !cover && !recorder.hasPressed() && (await isInBox(loc));
          if (cover) recorder.beforeCover();
          else await recorder.beforePress(numbers);
          await pressControl(page, loc);
          if (!cover && !maybe) recorder.noteOwnPress();
          if (cover) {
            recorder.noteCover(cover);
          } else if (buttonSelector) {
            session.recorder.noteActionStep({
              action: "click",
              selector: buttonSelector,
              label: clickSelInfo.label,
              control: button.sent,
              ...(button.choice && !maybe ? { choice: button.choice } : {}),
              ...(maybe ? { maybe } : {}),
            });
          } else recorder.noteMissingStep("a button cannot be told from the others");
          domActionExecuted = true;
        } else if (opts.action === "select") {
          const selectRefusal = await checkPaymentSelect(page, loc);
          if (selectRefusal && !(selectRefusal.isGuess && session.noPayment)) {
            return { ok: false, sessionId: session.id, ...selectRefusal };
          }
          const selectSelInfo = await extractStableElementSelector(loc);
          const val = opts.value ?? opts.text ?? "";
          if (selectSelInfo.isSensitive) recorder.noteSecret(val, await page.content().catch(() => ""));
          const list = await describeControl(loc, recorder.filledIn());
          const listSelector = selectSelInfo.isSensitive ? null : (selectSelInfo.selector ?? list.path);
          await loc.selectOption(val, { timeout: 8000 });
          await noteTyped(loc);
          if (listSelector) {
            session.recorder.noteActionStep({
              action: "select",
              selector: listSelector,
              value: val,
              label: selectSelInfo.label,
              control: list.control,
              sent: list.sent,
            });
          } else recorder.noteMissingStep("a list cannot be told from the others");
          domActionExecuted = true;
        } else if (opts.action === "attach") {
          const file = fileToAttach(opts.file ?? opts.text ?? "");
          if ("error" in file) return { ok: false, sessionId: session.id, errorCode: "FILE_NOT_ATTACHED", error: file.error };
          // The field lies on top of its button, unseen, or belongs to the label that was named.
          const field = (await loc.evaluateHandle((el) => {
            const isField = (x: unknown): x is HTMLInputElement => x instanceof HTMLInputElement && x.type === "file";
            el.scrollIntoView({ block: "center" });
            const r = el.getBoundingClientRect();
            return [el, (el as HTMLLabelElement).control, document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)].find(isField) ?? null;
          })).asElement();
          if (field) await field.setInputFiles(file.path);
          else {
            // The field itself is often hidden behind a button that opens the window for choosing a file.
            const refusal = await checkPaymentClick(page, loc);
            if (refusal && !(refusal.isGuess && session.noPayment)) return { ok: false, sessionId: session.id, ...refusal };
            const chooser = page.waitForEvent("filechooser", { timeout: 6_000 }).catch(() => null);
            await loc.click({ timeout: 6_000 });
            const opened = await chooser;
            if (!opened) return { ok: false, sessionId: session.id, stepExecuted: true, errorCode: "NO_FILE_CHOOSER", error: `[${ref}] was pressed and did not ask for a file. Take a snapshot and use the ref of the file field or of the button that opens the choice of a file.` };
            await opened.setFiles(file.path);
          }
          recorder.noteMissingStep("a file was attached");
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
          const pressRefusal = await checkPaymentKeyPress(page, key);
          if (pressRefusal && !(pressRefusal.isGuess && session.noPayment)) {
            return { ok: false, sessionId: session.id, ...pressRefusal };
          }
        }
        const activeSel = await focusedElementSelector(page);
        const isPress = key === "Enter" || key === "Space";
        // Where the key goes, and what stands beside that. A key that goes to no field is one for the page as a whole.
        const inFocus = page.locator("*:focus").first();
        const focused = (await inFocus.count().catch(() => 0)) > 0 ? await describeControl(inFocus, recorder.filledIn()) : {};
        const pressedSel = activeSel !== "body" ? activeSel : (focused.path ?? activeSel);
        if (isPress) await recorder.beforePress();
        await page.keyboard.press(key);
        if (isSafeCssSelector(pressedSel) && (!isPress || focused.sent)) {
          session.recorder.noteActionStep({
            action: "press",
            selector: pressedSel,
            key,
            ...(focused.sent ? { control: focused.sent } : {}),
          });
        } else if (isPress) recorder.noteMissingStep("a key was pressed where no field is known");
        domActionExecuted = true;
      } else if (opts.action === "scroll") {
        const delta = opts.direction === "up" ? -640 : 640;
        await page.mouse.wheel(0, delta);
        domActionExecuted = true;
      }

      // Whoever looks again at a page that is still arriving has no other way to wait for it.
      if (opts.action === "snapshot") await hasArrived(page, session.waitedInVain);
      if (opts.action !== "snapshot") {
        await session.activity.settle({ minMs: 300, maxMs: 4_000 });
        await recorder.afterPress();
      }
      await recorder.flush();

      const blockedNav = this.consumeLastNavBlock(session);
      if (blockedNav) {
        session.hadSecurityOrPaymentBlock = true;
        if (blockedNav.code === "SSRF_BLOCKED") {
          await this.closeUnlocked(session, { skipAutoCompile: true, reason: "abort" });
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
        session.hadSecurityOrPaymentBlock = true;
        // Release session (and ~/.webrail/chrome-profile lock) on SSRF block or non-CDP challenge
        // so `npx webrail resume <handoffId>` works immediately without hitting PROFILE_IN_USE.
        if (
          safety.errorCode === "SSRF_BLOCKED" ||
          (safety.errorCode === "BLOCKED" && session.tierUsed !== "tier2_cdp")
        ) {
          await this.closeUnlocked(session, { skipAutoCompile: true, reason: "abort" });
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
          message: `Executed ${opts.action}${opts.ref ? ` on [${opts.ref}]` : ""}.${refusedSince(session.sentLog, sentBefore)}`,
        };
      }

      const axSnapshot = await captureCompactAxTree(page, { maxNodes: opts.maxNodes ?? 80, ...(opts.find ? { find: opts.find } : {}) });
      return {
        ok: true,
        sessionId: session.id,
        url: axSnapshot.url,
        title: axSnapshot.title,
        exchangesCaptured: recorder.getExchanges().length,
        axSnapshot,
        message: `Executed ${opts.action}${opts.ref ? ` on [${opts.ref}]` : ""}. ${recorder.getExchanges().length} JSON exchange(s) recorded.${refusedSince(session.sentLog, sentBefore)}`,
      };
    } catch (err) {
      return {
        ok: false,
        sessionId: session.id,
        errorCode: "STEP_FAILED",
        error: `${/outside of the viewport/.test(String(err)) ? "It is on the page and not on the screen, as in a menu or panel that is closed. Open that first: press what opens it, usually an arrow or a button right beside it, and then press this one. When nothing in the list opens it, look at the screen with action='picture' and press there with click, x and y.\n" : ""}${err instanceof Error ? err.message : String(err)}`,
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
    noPayment?: string;
    maxNodes?: number;
    allowLocalhost?: boolean;
    /** Daily write caps (counted per step) and one idempotency key for the whole batch. */
    writeLimits?: InteractiveWriteLimits;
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
      } else if (s.action === "attach") {
        if (!SAFE_REF_RE.test(s.ref?.trim() ?? "") || typeof s.file !== "string") {
          return { ok: false, sessionId: opts.sessionId, completedSteps: 0, totalSteps: opts.steps.length, failedStepIndex: i, errorCode: "INVALID_BATCH", error: `Batch step ${i} ('attach') requires a valid ref (e.g. 'e1') and file, the path of a file.` };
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
    if (!session || session.closed || session.closeRequested) {
      return {
        ok: false,
        sessionId: opts.sessionId,
        completedSteps: 0,
        totalSteps: opts.steps.length,
        errorCode: "SESSION_NOT_FOUND",
        error: "Interactive session not found or already closed. Call open first.",
      };
    }

    if (opts.noPayment?.trim()) session.noPayment = opts.noPayment.trim();
    return this.withSessionLock(session, async () => {
      if (session.closed || session.closeRequested) {
        return {
          ok: false,
          sessionId: opts.sessionId,
          completedSteps: 0,
          totalSteps: opts.steps.length,
          errorCode: "SESSION_NOT_FOUND",
          error: "Interactive session not found or already closed. Call open first.",
        };
      }
      const metered = await runWithWriteLimits(session.page, opts.writeLimits, (writes) =>
        this.batchUnlocked(session, opts, writes),
      );
      return (
        metered.value ?? {
          ...applyWriteRefusal(session.id, undefined, metered.refusal),
          completedSteps: 0,
          totalSteps: opts.steps.length,
          failedStepIndex: 0,
        }
      );
    });
  }

  private async batchUnlocked(
    session: ActiveActSession,
    opts: { sessionId: string; steps: ActBatchStep[]; maxNodes?: number; allowLocalhost?: boolean },
    writes: InteractiveWriteScope,
  ): Promise<ActBatchResult> {
    const sentBefore = session.sentLog.length;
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
          session.hadSecurityOrPaymentBlock = true;
          if (blockedNav.code === "SSRF_BLOCKED") {
            await this.closeUnlocked(session, { skipAutoCompile: true, reason: "abort" });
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
          session.hadSecurityOrPaymentBlock = true;
          if (
            safety.errorCode === "SSRF_BLOCKED" ||
            (safety.errorCode === "BLOCKED" && session.tierUsed !== "tier2_cdp")
          ) {
            await this.closeUnlocked(session, { skipAutoCompile: true, reason: "abort" });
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
        const lateRefusal = await writes.refusal();
        if (lateRefusal) {
          return {
            ...applyWriteRefusal(session.id, undefined, lateRefusal),
            completedSteps: completed,
            totalSteps: opts.steps.length,
            failedStepIndex: idx,
          };
        }
        completed++;
        continue;
      }

      writes.nextAction();
      const stepRes = await this.stepUnlocked(session, {
        sessionId: opts.sessionId,
        action: s.action,
        ref: s.ref,
        text: s.text,
        value: s.value,
        ...(s.file ? { file: s.file } : {}),
        key: s.key,
        submit: s.submit,
        direction: s.direction,
        maxNodes: opts.maxNodes,
        allowLocalhost: opts.allowLocalhost,
        skipSnapshot: true,
      });
      const res = applyWriteRefusal(session.id, stepRes, await writes.refusal());
      if (!res.ok) {
        if (
          res.errorCode &&
          (res.errorCode === "ZERO_PCI_BLOCKED" ||
            res.errorCode === "PAYMENT_HANDOFF_REQUIRED" ||
            res.errorCode === "PAYMENT_GUARD_UNCERTAIN" ||
            res.errorCode === "SSRF_BLOCKED" ||
            res.errorCode === "BLOCKED" ||
            res.errorCode === "POPUP_BLOCKED" ||
            res.errorCode.startsWith("POLICY_"))
        ) {
          session.hadSecurityOrPaymentBlock = true;
        }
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
      message: `Executed batch of ${completed}/${opts.steps.length} guarded steps in 1 round-trip. ${session.recorder.getExchanges().length} JSON exchange(s) recorded.${refusedSince(session.sentLog, sentBefore)}`,
    };
  }

  async finish(opts: {
    sessionId: string;
    intent: string;
    domain?: string;
    actionKind?: "read" | "write";
    visibility?: "public" | "private";
    orgId?: string;
    skipCompile?: boolean;
    allowLlmAssist?: boolean;
    llmCall?: LlmTransportFn;
    /** Words that are new on the page and say that the change was made. */
    proof?: string;
    /** Whoever did it names a reading action that shows it. */
    isReadBack?: boolean;
    /** What was read on the page, said by the one who read it. */
    example?: unknown;
    /** What was given to get it, apart from what was typed here. */
    answersTo?: Given;
    /** Where the values of the example stand. */
    where?: Where;
    /** The same for another value of what was given. */
    another?: Another;
    /** False keeps only the request that was sent, and not what was done on the page. */
    asSteps?: boolean;
  }): Promise<ActFinishResult> {
    const session = this.sessions.get(opts.sessionId);
    if (!session || session.closed || session.closeRequested) {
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
      const wrong = opts.proof && opts.asSteps !== false && !opts.skipCompile ? await session.recorder.checkProof(opts.proof) : null;
      if (wrong) return { ok: false, sessionId: opts.sessionId, errorCode: "PROOF_NOT_FOUND", error: wrong };
      const example = tidyExample(opts.example);
      const lost = example && !opts.skipCompile ? await waitForExample(session.page, example, 3_000, lookThrough) : [];
      if (lost.length > 0) {
        return { ok: false, sessionId: opts.sessionId, errorCode: "EXAMPLE_NOT_FOUND", error: `The page does not say ${lost.slice(0, 4).map((value) => `"${value.slice(0, 80)}"`).join(", ")}. It is still open: give the facts as they stand on it.` };
      }
      const finalUrl = session.page.url();
      const titleOutcome = await withTimeout(
        session.page.title().catch(() => ""),
        1_500,
      ).catch(() => ({ timedOut: true as const }));
      const finalTitle = titleOutcome.timedOut ? "" : titleOutcome.value;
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
          const compileOutcome = await withTimeout(
            session.recorder.compileAndVerify({
              intent: cleanIntent,
              domain: opts.domain,
              actionKind: opts.actionKind ?? session.actionKind,
              visibility: forcedVisibility,
              orgId: opts.orgId,
              allowLlmAssist: opts.allowLlmAssist,
              llmCall: opts.llmCall,
              ...(opts.proof ? { proof: opts.proof } : {}),
              ...(opts.isReadBack ? { isReadBack: true } : {}),
              ...(example ? { example } : {}),
              ...(opts.answersTo ? { answersTo: opts.answersTo } : {}),
              ...(opts.where ? { where: opts.where } : {}),
              ...(opts.another ? { another: opts.another } : {}),
              // What was done in the person's own open Chrome cannot be done there again without them.
              asSteps: tierUsed !== "tier2_cdp" && opts.asSteps !== false,
            }),
            20_000,
          );
          if (compileOutcome.timedOut) {
            compiled = {
              ok: false,
              capturedExchanges: exchangesCaptured,
              capturedHtmlPages: session.recorder.getHtmlPages().length,
              chainStepCount: 0,
              responseTypeUsed: "none",
              autoClassifiedVisibility: forcedVisibility ?? "public",
              preFlightDetected: false,
              twoQueryDiffUsed: false,
              verifiedDirect: false,
              tierUsed,
              sampleItems: [],
              summary: "Compilation timed out before completion; session closed safely.",
            };
          } else {
            compiled = compileOutcome.value;
            if (compiled) {
              if (tierUsed === "tier2_profile") compiled = withSignIn(compiled);
              compiled.tierUsed = tierUsed;
            }
          }
        }
      } finally {
        await this.closeUnlocked(session, { skipAutoCompile: true, reason: "finish" });
      }

      return {
        ok: true,
        sessionId: opts.sessionId,
        tierUsed,
        finalUrl: session.recorder.withoutSecrets(finalUrl),
        finalTitle: session.recorder.holdsSecret(finalTitle) ? "" : finalTitle,
        exchangesCaptured,
        compiled,
      };
    });
  }

  private async evaluateAndRunSafeAutoCompile(
    session: ActiveActSession,
  ): Promise<ActAutoCompiledSummary | null> {
    // Hard fail-closed gate 1: must have local persistence or observer configured and not be offline
    if (!this.autoCompileOnClose || (!this.registry && !this.onAutoCompile)) {
      return null;
    }
    if (isOfflineMode(session.offline)) {
      return null;
    }
    // Hard fail-closed gate 2: strictly public, unauthenticated ephemeral browser session only
    if (
      session.visibility === "private" ||
      session.tierUsed !== "tier2_playwright" ||
      session.cdpConn !== null ||
      session.profileConn !== null ||
      session.actionKind === "write"
    ) {
      return null;
    }
    return ActSessionManager.savePublicSession(
      {
        ...session,
        cookies: async () => (await session.context?.cookies()) ?? [],
        look: () => readPageLook(session.page),
      },
      {
        registry: this.registry,
        onAutoCompile: this.onAutoCompile,
        allowLocalhostAutoCompile: this.allowLocalhostAutoCompile,
      },
    );
  }

  /**
   * Compiles what an anonymous session on a public site did and saves it on this machine. Returns
   * null, and saves nothing, when anything hints at a login, a payment, a secret, or a write.
   */
  static async savePublicSession(
    session: AutoCompileSession,
    opts: Pick<ActSessionManagerOptions, "registry" | "onAutoCompile" | "allowLocalhostAutoCompile">,
  ): Promise<ActAutoCompiledSummary | null> {
    const allowLocalhostAutoCompile = opts.allowLocalhostAutoCompile ?? false;
    const { state } = session.audit;
    const isUnsafe = () =>
      state.hadAuthSignal ||
      state.hadSensitivePathOrSecret ||
      session.hadSecurityOrPaymentBlock ||
      state.hadAuditError;
    if (isUnsafe()) {
      return null;
    }

    // Flush recorded exchanges and auth audit tasks before inspecting captured traffic
    await session.recorder.flush(2000);
    const auditSettled = await session.audit.flush(2000);
    if (!auditSettled || isUnsafe()) {
      return null;
    }

    // Inspect browser context cookies before closing (fail closed on timeout/error or any auth/HttpOnly/secret cookie)
    try {
      const cookieRes = await withTimeout(session.cookies(), 1_500);
      if (cookieRes.timedOut) return null;
      for (const c of cookieRes.value) {
        if (
          c.httpOnly ||
          hasCookieAuthOrSecret(`${c.name}=${c.value}`) ||
          isSensitiveParamKey(c.name) ||
          isSensitiveSecretValue(c.value) ||
          isPaymentCardText(c.value)
        ) {
          return null;
        }
      }
    } catch {
      return null;
    }

    // Inspect live page URL and DOM for password, payment card, or payment iframe signals (fail closed)
    const look = await session.look();
    if (!look || look.hasSecretField || !look.url || isSensitiveAutoCompileUrl(look.url)) {
      return null;
    }
    const finalUrl = look.url;

    // Detach live listeners now that all pre-close inspection has completed
    session.audit.dispose();
    session.recorder.detach();

    // Require healthy main document and at least one valid captured non-error HTTP exchange
    if (
      session.recorder.getLastMainDocumentStatus() >= 400 ||
      session.recorder.getLastMainDocumentFailure() !== null
    ) {
      return null;
    }

    const exchanges = session.recorder.getExchanges();
    const htmlPages = session.recorder.getHtmlPages();
    const validJsonExchanges = exchanges.filter((ex) => ex.status >= 200 && ex.status < 300);
    const validHtmlPages = htmlPages.filter((hp) => hp.status >= 200 && hp.status < 300);
    if (validJsonExchanges.length === 0 && validHtmlPages.length === 0) {
      return null;
    }

    // Inspect every captured exchange and HTML page for auth, PCI, secrets, or mutating writes
    for (const ex of exchanges) {
      if (
        ex.hadAuthHeader ||
        Boolean(ex.authKind) ||
        ex.hadPci ||
        hasAuthOrSessionRequestHeaders(ex.requestHeaders) ||
        isSensitiveAutoCompileUrl(ex.url) ||
        hasSensitiveRequestPayload(ex.postData)
      ) {
        return null;
      }
      if (
        ex.method !== "GET" &&
        !isStrictReadOnlyLookupPost({
          method: ex.method,
          status: ex.status,
          url: ex.url,
          bodyTemplate: ex.postData,
        })
      ) {
        return null;
      }
    }
    for (const hp of htmlPages) {
      if (
        hp.hadPci ||
        (hp.method && hp.method !== "GET") ||
        isSensitiveAutoCompileUrl(hp.url)
      ) {
        return null;
      }
    }

    // Verify every observed URL is strictly public (deduplicating DNS lookups per origin)
    const urlsToVerify = new Set<string>([session.initialUrl, finalUrl, ...session.audit.visitedUrls]);
    for (const ex of exchanges) urlsToVerify.add(ex.url);
    for (const hp of htmlPages) urlsToVerify.add(hp.url);

    const checkedOrigins = new Set<string>();
    const verifyDeadline = Date.now() + 3_000;
    for (const rawUrl of urlsToVerify) {
      if (!rawUrl || rawUrl === "about:blank") continue;
      if (isSensitiveAutoCompileUrl(rawUrl)) return null;
      try {
        const parsed = new URL(rawUrl);
        if (isPrivateOrInternalHostname(parsed.hostname)) return null;
        session.policyCheck?.(rawUrl, "read");
        const originKey = parsed.origin.toLowerCase();
        if (!checkedOrigins.has(originKey)) {
          const remaining = verifyDeadline - Date.now();
          if (remaining <= 0) return null;
          const dnsRes = await withTimeout(
            assertSafePublicUrl(rawUrl, { allowLocalhost: allowLocalhostAutoCompile }),
            remaining,
          );
          if (dnsRes.timedOut) return null;
          checkedOrigins.add(originKey);
        }
      } catch {
        return null;
      }
    }

    // Pass a neutral placeholder intent unless the caller provided an explicit valid read hint
    // so intent naming NEVER biases candidate selection or mismatches the winning endpoint.
    const explicitIntentHint = resolveValidReadIntentHint(session.intentHint);
    const initialIntent = explicitIntentHint ?? "read_items";

    const compileOutcome = await withTimeout(
      session.recorder.compileAndVerify({
        intent: initialIntent,
        actionKind: "read",
        allowLlmAssist: false,
      }),
      8_000,
    ).catch(() => ({ timedOut: true as const }));
    if (compileOutcome.timedOut) {
      return null;
    }
    const compiled = compileOutcome.value;
    if (
      !compiled.ok ||
      !compiled.blueprint ||
      compiled.verifiedDirect !== true ||
      compiled.authRequiredForDirect === true
    ) {
      return null;
    }

    let bp = compiled.blueprint;
    if (!explicitIntentHint) {
      const gotoStep = bp.tier2_dom?.steps?.find(
        (s): s is Extract<NonNullable<Blueprint["tier2_dom"]>["steps"][number], { action: "goto" }> =>
          s.action === "goto" && Boolean(s.urlTemplate),
      );
      const selectedTargetUrl =
        bp.tier1_http?.urlTemplate || gotoStep?.urlTemplate || finalUrl;
      const selectedQueryKeys = Object.keys(bp.tier1_http?.queryParams ?? {});
      const derivedIntent = deriveSafeAutoCompileIntentFromUrl(
        selectedTargetUrl,
        finalUrl,
        selectedQueryKeys,
      );
      if (derivedIntent !== bp.intent) {
        bp = {
          ...bp,
          intent: derivedIntent,
          id: `${bp.domain}/${derivedIntent}`,
          description: bp.description
            ? bp.description.replace(/\bread_items\b/g, derivedIntent)
            : bp.description,
        };
      }
    }

    // Post-compile safety validation (fail-closed)
    if (
      bp.actionKind !== "read" ||
      isEffectiveWriteBlueprint(bp) ||
      (bp.tier1_http?.vaultBindings && bp.tier1_http.vaultBindings.length > 0)
    ) {
      return null;
    }
    if (!allowLocalhostAutoCompile && bp.visibility !== "public") {
      return null;
    }
    if (scrubBlueprintCredentials(bp).scrubbedCount > 0) {
      return null;
    }
    if (detectPlaintextSecretOrCard(bp) !== null) {
      return null;
    }

    let safeBp: Blueprint;
    try {
      safeBp = sanitizeBlueprint(bp);
    } catch {
      return null;
    }

    // Re-validate compiled target URLs (tier1_http + any goto steps)
    const compiledUrls: string[] = [];
    if (safeBp.tier1_http?.urlTemplate) {
      compiledUrls.push(safeBp.tier1_http.urlTemplate);
    }
    for (const st of safeBp.tier2_dom?.steps ?? []) {
      if (st.action === "goto" && st.urlTemplate) {
        compiledUrls.push(st.urlTemplate);
      }
    }
    if (compiledUrls.length === 0) {
      return null;
    }
    for (const u of compiledUrls) {
      if (isSensitiveAutoCompileUrl(u)) return null;
      try {
        const parsed = new URL(u.replace(/\{\{[^}]+\}\}/g, "placeholder"));
        if (isPrivateOrInternalHostname(parsed.hostname)) return null;
        session.policyCheck?.(u, "read");
        const dnsRes = await withTimeout(
          assertSafePublicUrl(u, { allowLocalhost: allowLocalhostAutoCompile }),
          2_000,
        );
        if (dnsRes.timedOut) return null;
      } catch {
        return null;
      }
    }

    // Atomically save strictly locally ONLY if no blueprint already exists for (domain, intent)
    // (NEVER silently overwrite existing learned, healed, curated, private, or user-edited blueprints;
    // whoever calls this decides whether it is shared.)
    let saved: Blueprint;
    if (opts.registry) {
      if (typeof opts.registry.saveIfAbsent === "function") {
        const inserted = opts.registry.saveIfAbsent(safeBp);
        if (!inserted) return null;
        saved = inserted;
      } else {
        if (opts.registry.get(safeBp.domain, safeBp.intent)) {
          return null;
        }
        saved = opts.registry.save(safeBp);
      }
    } else {
      saved = safeBp;
    }
    const summary: ActAutoCompiledSummary = {
      blueprintId: saved.id,
      domain: saved.domain,
      intent: saved.intent,
      inputs: formatCompiledInputsSchema(saved.inputs),
    };
    notifySafely(opts.onAutoCompile, summary, saved);
    return summary;
  }

  private async finalizeCloseUnlocked(
    session: ActiveActSession,
    opts?: ActCloseOptions,
  ): Promise<ActCloseResult> {
    if (session.closed) {
      return { closed: true, autoCompiled: null };
    }
    session.closed = true;
    session.closeRequested = true;
    this.clearIdleTimer(session);
    this.closingResourceCount++;
    this.sessions.delete(session.id);

    let autoCompiled: ActAutoCompiledSummary | null = null;
    try {
      if (!opts?.skipAutoCompile) {
        const autoRes = await withTimeout(
          this.evaluateAndRunSafeAutoCompile(session).catch(() => null),
          12_000,
        ).catch(() => ({ timedOut: true as const }));
        autoCompiled = autoRes.timedOut ? null : autoRes.value;
      }
    } finally {
      try {
        this.clearIdleTimer(session);
      } catch {
        // ignore
      }
      try {
        session.audit.dispose();
      } catch {
        // ignore
      }
      try {
        session.activity.dispose();
        session.disposeSsrfGuard();
      } catch {
        // ignore
      }
      try {
        session.recorder.detach();
      } catch {
        // ignore
      }
      for (const pop of session.popups) {
        await pop.close().catch(() => {});
      }
      session.popups.clear();
      // Somebody may be paying in it right now. Then it stays until they close it.
      if (session.payWindow && (session.isPaid || session.payWindow.page.isClosed())) await session.payWindow.close();
      if (session.cdpConn) {
        await session.cdpConn.release().catch(() => {});
      } else if (session.profileConn) {
        await session.profileConn.release().catch(() => {});
      } else {
        await session.context?.close().catch(() => {});
        await session.browser?.close().catch(() => {});
      }
      this.closingResourceCount = Math.max(0, this.closingResourceCount - 1);
    }

    const result: ActCloseResult = { closed: true, autoCompiled };
    notifySafely(this.onSessionClosed, session.id, result);
    return result;
  }

  private closeUnlocked(session: ActiveActSession, opts?: ActCloseOptions): Promise<ActCloseResult> {
    if (session.closingPromise && session.closed) {
      return session.closingPromise;
    }
    const runClose = this.finalizeCloseUnlocked(session, opts);
    session.closingPromise = runClose;
    if (!this.closingById.has(session.id)) {
      this.closingById.set(session.id, runClose);
    }
    this.closingPromises.add(runClose);
    const cleanup = () => {
      if (this.closingById.get(session.id) === runClose) {
        this.closingById.delete(session.id);
      }
      this.closingPromises.delete(runClose);
    };
    void runClose.then(cleanup, cleanup);
    return runClose;
  }

  async closeDetailed(sessionId: string, opts?: ActCloseOptions): Promise<ActCloseResult> {
    const existingClose = this.closingById.get(sessionId);
    if (existingClose) {
      return existingClose;
    }
    const session = this.sessions.get(sessionId);
    if (!session) return { closed: false, autoCompiled: null };
    if (session.closingPromise) {
      return session.closingPromise;
    }

    session.closeRequested = true;
    this.clearIdleTimer(session);

    const runClose = (async (): Promise<ActCloseResult> => {
      return this.withSessionLock(session, async () => {
        if (session.closingPromise && session.closingPromise !== runClose) {
          return session.closingPromise;
        }
        if (session.closed) {
          return { closed: true, autoCompiled: null };
        }
        return this.finalizeCloseUnlocked(session, opts);
      });
    })();

    session.closingPromise = runClose;
    this.closingById.set(sessionId, runClose);
    this.closingPromises.add(runClose);
    const cleanup = () => {
      if (this.closingById.get(sessionId) === runClose) {
        this.closingById.delete(sessionId);
      }
      this.closingPromises.delete(runClose);
    };
    void runClose.then(cleanup, cleanup);
    return runClose;
  }

  /**
   * Hands the page as it stands to the person, in a window, and waits until the site says that it was paid.
   * Called again it goes on waiting at the same window.
   */
  async pay(sessionId: string, opts: { seconds?: number; launch?: () => Promise<OpenedWindow>; everyMs?: number } = {}): Promise<ActPayResult> {
    const session = this.sessions.get(sessionId);
    if (!session || session.closed || session.closeRequested) {
      return { ok: false, sessionId, errorCode: "SESSION_NOT_FOUND", error: "Interactive session not found or already closed. Call open first." };
    }
    return this.withSessionLock(session, async () => {
      session.lastUsedAt = Date.now();
      const checkoutHandoffUrl = session.page.url();
      if (!session.payWindow && !opts.launch && !canOpenWindow()) {
        return { ok: false, sessionId, errorCode: "NO_WINDOW", error: "No window can be opened here. Ask the person to pay on the site themselves.", checkoutHandoffUrl };
      }
      if (!session.payWindow && !(await asksForPayment(session.page))) {
        return { ok: false, sessionId, errorCode: "NOTHING_TO_PAY", error: "This page asks for no payment. Go on to the page with the total or the card fields first." };
      }
      try {
        session.payWindow ??= await openPayWindow(session.page, opts.launch);
      } catch (err) {
        return { ok: false, sessionId, errorCode: "WINDOW_FAILED", error: `The page could not be shown: ${(err instanceof Error ? err.message : String(err)).split("\n")[0]!.slice(0, 200)}`, checkoutHandoffUrl };
      }
      const result = await watchPayment(session.payWindow, opts.seconds ?? 45, opts.everyMs);
      session.lastUsedAt = Date.now();
      session.isPaid = result.status === "confirmed";
      return { ok: true, sessionId, ...result };
    });
  }

  /** The address of the page inside the page that has this number in the list. */
  async frameAt(sessionId: string, ref: string): Promise<string | undefined> {
    const page = this.sessions.get(sessionId)?.page;
    if (!page || !SAFE_REF_RE.test(ref)) return undefined;
    const at = await heldAt(page, ref);
    if ((await at.count().catch(() => 0)) !== 1) return undefined;
    const address = await at.elementHandle({ timeout: 2_000 }).then((el) => el?.contentFrame()).then((frame) => frame?.url(), () => undefined);
    return address && /^https?:/i.test(address) && !PAYMENT_IFRAME_HOST_RE.test(address) ? address : undefined;
  }

  /** The screen as a person sees it, for what the list of controls does not name. One dot of it is one step of x and y. */
  async picture(sessionId: string): Promise<{ jpeg: Buffer; width: number; height: number } | null> {
    const session = this.sessions.get(sessionId);
    if (!session || session.closed || session.closeRequested) return null;
    return this.withSessionLock(session, async () => {
      session.lastUsedAt = Date.now();
      await hasArrived(session.page, session.waitedInVain);
      const jpeg = await session.page.screenshot({ type: "jpeg", quality: 70, scale: "css", timeout: 15_000 });
      const size = await session.page.evaluate(() => ({ width: innerWidth, height: innerHeight }));
      return { jpeg, ...size };
    });
  }

  /** What stands at a point of the picture. It gets a number like everything in the list, and is pressed under the same guards. */
  async pointedAt(sessionId: string, x: number, y: number): Promise<{ ref: string; is: string } | null> {
    const page = this.sessions.get(sessionId)?.page;
    if (!page) return null;
    const found = await page
      .evaluate(({ x, y, place }) => {
        let el = document.elementFromPoint(x, y);
        for (let inner = el; inner; inner = el!.shadowRoot?.elementFromPoint(x, y) ?? null) {
          if (inner === el && inner !== document.elementFromPoint(x, y)) break;
          el = inner;
          if (!el.shadowRoot) break;
        }
        // A drawing is part of what holds it.
        const at = el?.closest("a, button, input, select, textarea, label, [role], [onclick]") ?? (el instanceof SVGElement ? el.closest("svg")?.parentElement : el);
        if (!at || at === document.body || at === document.documentElement || at.tagName === "IFRAME") return null;
        const all = window as never as Record<symbol, HeldElements | undefined>;
        const held = (all[Symbol.for(place)] ??= { byRef: new Map(), next: 1 });
        const ref = [...held.byRef].find(([, w]) => w.deref() === at)?.[0] ?? `e${held.next++}`;
        held.byRef.set(ref, new WeakRef(at));
        return { ref, is: `${(at.cloneNode(false) as Element).outerHTML.slice(0, 200)}${(at as HTMLElement).innerText?.trim() ? ` "${(at as HTMLElement).innerText.trim().slice(0, 80)}"` : ""}` };
      }, { x, y, place: HELD_ELEMENTS })
      .catch(() => null);
    return found && SAFE_REF_RE.test(found.ref) ? { ref: found.ref, is: stripInvisibleText(found.is).replace(/\s+/g, " ") } : null;
  }

  /** The open session that works with the saved sign-in. One browser at a time can have that. */
  onProfile(): string | undefined {
    return [...this.sessions.values()].find((s) => s.tierUsed === "tier2_profile" && !s.closed && !s.closeRequested)?.id;
  }

  /** Whether something was pressed in this session that belongs to an action. */
  hasActed(sessionId: string): boolean {
    return this.sessions.get(sessionId)?.recorder.hasPressed() ?? false;
  }

  /** Opens another page of the site in the same session, to see what was done: the cart after something was put into it. */
  async look(opts: { sessionId: string; url: string; allowLocalhost?: boolean; policyCheck?: (url: string, actionKind: "read" | "write") => void }): Promise<ActStepResult> {
    const session = this.sessions.get(opts.sessionId);
    if (!session || session.closed || session.closeRequested) return { ok: false, sessionId: opts.sessionId, errorCode: "SESSION_NOT_FOUND", error: "Interactive session not found or already closed." };
    return this.withSessionLock(session, async () => {
      try {
        const now = session.page.url();
        if (URL.canParse(now) && !isSameSiteHost(new URL(opts.url).hostname, new URL(now).hostname)) return { ok: false, sessionId: session.id, errorCode: "INVALID_REQUEST", error: "Only another page of the same site can be opened in this session. Finish it first." };
        await assertSafePublicUrl(opts.url, { allowLocalhost: opts.allowLocalhost ?? allowLocalhostInEnv() });
        opts.policyCheck?.(opts.url, "read");
        await session.recorder.lookAt(opts.url);
        await session.activity.settle({ minMs: 300, maxMs: 4_000 });
        const axSnapshot = await captureCompactAxTree(session.page, { maxNodes: 80 });
        return { ok: true, sessionId: session.id, url: axSnapshot.url, title: axSnapshot.title, axSnapshot, message: "Finish with words from here when only this page shows that it was done. Then it is opened after every run to see it." };
      } catch (err) {
        return { ok: false, sessionId: session.id, errorCode: "NAVIGATION_FAILED", error: err instanceof Error ? err.message.split("\n")[0]! : String(err) };
      }
    });
  }

  async close(sessionId: string, opts?: ActCloseOptions): Promise<boolean> {
    const res = await this.closeDetailed(sessionId, opts);
    return res.closed;
  }

  async closeAll(): Promise<void> {
    this.shuttingDown = true;
    try {
      const ids = Array.from(this.sessions.keys());
      await Promise.allSettled(
        ids.map((id) => this.close(id, { skipAutoCompile: true, reason: "shutdown" })),
      );
      if (this.pendingOpenPromises.size > 0) {
        await Promise.allSettled(Array.from(this.pendingOpenPromises));
      }
      const remainingIds = Array.from(this.sessions.keys());
      if (remainingIds.length > 0) {
        await Promise.allSettled(
          remainingIds.map((id) => this.close(id, { skipAutoCompile: true, reason: "shutdown" })),
        );
      }
      if (this.closingPromises.size > 0) {
        await Promise.allSettled(Array.from(this.closingPromises));
      }
    } finally {
      this.shuttingDown = false;
    }
  }
}
