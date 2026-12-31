import type { Page } from "playwright";
import { findConfirmation } from "../compiler/sent-form.js";
import { openWindow, type OpenedWindow } from "./browser-window.js";

/**
 * The last step of a purchase on a site that has no checkout for agents: the page as far as it was filled in, in a
 * window that the person sees. They check the amount, enter how they pay and press the button. Here it is only
 * watched for the sentence that says it worked; what they type is neither read nor kept.
 */


export interface PayWindow {
  page: Page;
  close: () => Promise<void>;
  /** The page as it was before paying. */
  before: { url: string; html: string };
  /** What the site asks for, as it writes it. */
  amount?: string;
}

export interface PayResult {
  status: "waiting" | "confirmed" | "closed";
  url?: string;
  amount?: string;
  /** What the site says about it, in its own words. */
  siteSays?: string;
  orderNumber?: string;
}

/** The total a page asks for. Runs in the page. */
function readTotal(): string | undefined {
  const money = /(?:[$€£¥₩]|(?:USD|EUR|GBP|CAD|AUD|KRW|JPY)\s?)\s?\d[\d.,\s]*\d|\d[\d.,]*\s?(?:[$€£¥₩\uC6D0]|USD|EUR|GBP|CAD|AUD|KRW|JPY)/;
  const name = /^(?:(?:order|grand|estimated)\s+)?total\b(?!.*(?:saved|savings|discount|items))|^(?:amount|total)\s+(?:due|to pay|payable)|^(?:to pay|you pay)\b|^(?:\uCD1D|\uCD5C\uC885|\uACB0\uC81C)\s*(?:\uACB0\uC81C)?\s*(?:\uAE08\uC561|\uD569\uACC4)|^\uD569\uACC4|^gesamt|^total à payer|^importe total/i;
  const found: Array<{ text: string; size: number }> = [];
  for (const el of Array.from(document.querySelectorAll("*")).slice(0, 20_000)) {
    if (el.childElementCount > 6 || !(el as HTMLElement).innerText) continue;
    const text = (el as HTMLElement).innerText.replace(/\s+/g, " ").trim();
    if (text.length > 80 || !name.test(text)) continue;
    const amount = money.exec(text)?.[0] ?? money.exec((el.nextElementSibling as HTMLElement | null)?.innerText ?? "")?.[0] ?? money.exec((el.parentElement?.innerText ?? "").slice(0, 200))?.[0];
    if (amount) found.push({ text: amount.trim(), size: parseFloat(getComputedStyle(el).fontSize) || 0 });
  }
  return found.sort((a, b) => b.size - a.size)[0]?.text;
}

/** Runs in the page. */
function hasPaymentFields(): boolean {
  const fields = "input[autocomplete^='cc-'],input[name*='cardnumber' i],input[name*='card_number' i],input[name*='cvc' i],input[name*='cvv' i],iframe[src*='stripe.com' i],iframe[src*='braintree' i],iframe[src*='adyen' i],iframe[src*='shopifycs' i]";
  // Payment scripts leave empty frames on every page of a site.
  return Array.from(document.querySelectorAll(fields)).some((e) => e.getBoundingClientRect().height > 12 && e.getBoundingClientRect().width > 40);
}

/** Whether there is anything to pay on this page. */
export async function asksForPayment(page: Page): Promise<boolean> {
  return (await page.evaluate(hasPaymentFields).catch(() => false)) || Boolean(await page.evaluate(readTotal).catch(() => undefined));
}

/** Opens the page where it stands, with the cart and the entries that the site keeps for this visit. */
export async function openPayWindow(from: Page, launch: () => Promise<OpenedWindow> = openWindow): Promise<PayWindow> {
  const url = from.url();
  const [cookies, kept, amount] = await Promise.all([
    from.context().cookies(),
    from.evaluate(() => ({ origin: location.origin, local: { ...localStorage }, session: { ...sessionStorage } })).catch(() => null),
    from.evaluate(readTotal).catch(() => undefined),
  ]);
  const { context, close } = await launch();
  try {
    if (cookies.length > 0) await context.addCookies(cookies);
    if (kept) {
      await context.addInitScript((state) => {
        if (location.origin !== state.origin || sessionStorage.getItem("__kept")) return;
        sessionStorage.setItem("__kept", "1");
        for (const [key, value] of Object.entries(state.local)) localStorage.setItem(key, String(value));
        for (const [key, value] of Object.entries(state.session)) sessionStorage.setItem(key, String(value));
      }, kept);
    }
    const page = await context.newPage();
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 30_000 });
    await page.waitForLoadState("load", { timeout: 8_000 }).catch(() => {});
    await page.bringToFront().catch(() => {});
    const shown = (await page.evaluate(readTotal).catch(() => undefined)) ?? amount;
    return { page, close, before: { url: page.url(), html: await page.content().catch(() => "") }, ...(shown ? { amount: shown } : {}) };
  } catch (err) {
    await close();
    throw err;
  }
}

const ORDER_NUMBER = /(?:order|confirmation|reference|receipt|booking|\uC8FC\uBB38|\uC608\uC57D|\uC811\uC218)\s*(?:number|no\.?|code|id|\uBC88\uD638)?\s*(?:is\s*)?[:#]?\s*#?\s*([A-Z]{0,6}-?\d[A-Z0-9-]{2,24})\b/i;

/** Waits until the site says that it worked, or the person closes the window, or the time is up. */
export async function watchPayment(window: PayWindow, seconds: number, everyMs = 1_000): Promise<PayResult> {
  const until = Date.now() + Math.min(Math.max(seconds, 0), 300) * 1_000;
  const about = window.amount ? { amount: window.amount } : {};
  for (;;) {
    if (window.page.isClosed()) return { status: "closed", ...about };
    const html = await window.page.content().catch(() => "");
    const url = window.page.isClosed() ? undefined : window.page.url();
    // A page that still asks how to pay has not taken anything, whatever else it says.
    const isAsking = await window.page.evaluate(hasPaymentFields).catch(() => true);
    const said = html && !isAsking ? findConfirmation(html, window.before, []) : null;
    if (said) {
      const text = await window.page.evaluate(() => document.body?.innerText.slice(0, 20_000) ?? "").catch(() => "");
      const orderNumber = ORDER_NUMBER.exec(text)?.[1];
      return { status: "confirmed", siteSays: said.title.slice(0, 200), ...(url ? { url } : {}), ...about, ...(orderNumber ? { orderNumber } : {}) };
    }
    if (Date.now() + everyMs > until) return { status: "waiting", ...(url ? { url } : {}), ...about };
    await window.page.waitForTimeout(everyMs).catch(() => {});
  }
}
