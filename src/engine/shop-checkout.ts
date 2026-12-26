import { isSameSiteHost } from "./public-suffix.js";
import { executeHttp, type HttpRequestOptions } from "./http-client.js";
import { canOpenWindow } from "./browser-window.js";
import { openPage } from "./open-page.js";
import { normalizeDomain } from "../registry/store.js";

/**
 * Buying in a store without ever paying for the person. Stores publish an interface for this themselves
 * (`/.well-known/ucp`): it takes the items and the address, says what everything costs with shipping and tax, and
 * hands out the address of the store's own page to pay on. The person pays there, with whatever they always use.
 * Neither a card number nor a payment button passes through here.
 */

export interface CheckoutBuyer {
  email?: string;
  phone?: string;
  firstName?: string;
  lastName?: string;
  street?: string;
  street2?: string;
  city?: string;
  region?: string;
  postalCode?: string;
  /** Two letters, such as "US". */
  country?: string;
}

export interface CheckoutRequest {
  domain: string;
  items: Array<{ variantId: string | number; quantity?: number }>;
  buyer?: CheckoutBuyer;
  /** One of the `shipping` ids that came back before. The store chooses one otherwise. */
  shippingId?: string;
  discountCode?: string;
  /** The most it may cost in the end, with shipping and tax. Above it nothing is handed out to pay. */
  maxTotal?: number;
  currency?: string;
}

export type CheckoutStatus = "incomplete" | "ready_to_pay" | "paid" | "canceled" | "expired";

export interface CheckoutView {
  ok: true;
  domain: string;
  checkoutId: string;
  status: CheckoutStatus;
  items: Array<{ title: string; quantity: number; amount: number }>;
  /** Everything that adds up to the total, in the words of the store. */
  amounts: Array<{ label: string; amount: number }>;
  total: number;
  currency: string;
  /** False while shipping is not in it, because there is no address yet. */
  includesShipping: boolean;
  shipping?: Array<{ id: string; title: string; note?: string; amount: number; isSelected: boolean }>;
  /** What the store still wants to know. The person can also enter it on the page they pay on. */
  missing?: string[];
  payUrl?: string;
  expiresAt?: string;
  order?: { id: string; url?: string };
  wasOpened?: boolean;
}

export interface CheckoutFailure {
  ok: false;
  errorCode: "CHECKOUT_NOT_OFFERED" | "CHECKOUT_REFUSED" | "CHECKOUT_OVER_LIMIT" | "CHECKOUT_NOT_SET_UP" | "INVALID_REQUEST" | "OFFLINE_BLOCKED";
  error: string;
  total?: number;
  currency?: string;
}
export type CheckoutResult = CheckoutView | CheckoutFailure;

export interface CheckoutOptions {
  /** Address of the public description of this tool. Stores ask every tool for it. */
  agentProfile?: string;
  policyCheck?: HttpRequestOptions["policyCheck"];
  enforcePublicHost?: boolean;
  signal?: AbortSignal;
  /** For tests. */
  open?: (url: string) => void;
  delayMs?: number;
}

type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);
const list = (value: unknown): Json[] => (Array.isArray(value) ? value.filter(isObject) : []);
const text = (value: unknown, max = 300): string => (typeof value === "string" ? value.replace(/\s+/g, " ").trim().slice(0, max) : "");

class CheckoutError extends Error {
  constructor(
    readonly code: CheckoutFailure["errorCode"],
    message: string,
    readonly about: { total?: number; currency?: string } = {},
  ) {
    super(message);
  }
}
const fail = (code: CheckoutFailure["errorCode"], message: string, about?: { total?: number; currency?: string }): never => {
  throw new CheckoutError(code, message, about);
};


/** Where the store takes orders from tools, as it says itself. */
async function findEndpoint(domain: string, opts: CheckoutOptions): Promise<string> {
  const url = `https://${domain}/.well-known/ucp`;
  const none = `${domain} has no checkout for agents. Add the item to the cart with webrail_run (add_to_cart) and let the person pay on the cart page.`;
  const answer = await executeHttp({ method: "GET", url, headers: { accept: "application/json" }, timeoutMs: 10_000, actionKind: "read", ...passed(opts) });
  if (answer.status !== 200) return fail("CHECKOUT_NOT_OFFERED", none);
  let services: unknown;
  try {
    services = ((JSON.parse(answer.body) as { ucp?: { services?: Json } }).ucp?.services ?? {})["dev.ucp.shopping"];
  } catch {
    return fail("CHECKOUT_NOT_OFFERED", none);
  }
  const endpoint = list(services).find((s) => s.transport === "mcp" && typeof s.endpoint === "string")?.endpoint as string | undefined;
  if (!endpoint || !URL.canParse(endpoint) || new URL(endpoint).protocol !== "https:") return fail("CHECKOUT_NOT_OFFERED", none);
  return endpoint;
}

const passed = (opts: CheckoutOptions) => ({
  ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}),
  ...(opts.enforcePublicHost !== undefined ? { enforcePublicHost: opts.enforcePublicHost } : {}),
  ...(opts.signal ? { signal: opts.signal } : {}),
});

async function call(endpoint: string, tool: string, args: Json, opts: CheckoutOptions): Promise<Json> {
  const profile = opts.agentProfile ?? process.env.WEBRAIL_AGENT_PROFILE?.trim();
  if (!profile || !URL.canParse(profile) || new URL(profile).protocol !== "https:") {
    return fail("CHECKOUT_NOT_SET_UP", "Stores ask every tool for the address of its public description. Set WEBRAIL_AGENT_PROFILE to it.");
  }
  const answer = await executeHttp({
    method: "POST",
    url: endpoint,
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: { meta: { "ucp-agent": { profile } }, ...args } } }),
    timeoutMs: 20_000,
    // Asking for a price orders nothing.
    actionKind: tool === "get_checkout" ? "read" : "write",
    maxRedirects: 0,
    ...passed(opts),
  });
  if (answer.status === 429) return fail("CHECKOUT_REFUSED", "The store asks to wait a moment (HTTP 429). Try again in a minute.");
  let parsed: Json;
  try {
    parsed = JSON.parse(answer.body.startsWith("{") ? answer.body : (/^data: (.*)$/m.exec(answer.body)?.[1] ?? "")) as Json;
  } catch {
    return fail("CHECKOUT_REFUSED", `The store did not answer in a way that can be read (HTTP ${answer.status}).`);
  }
  const result = isObject(parsed.result) ? parsed.result : {};
  const content = isObject(result.structuredContent) ? result.structuredContent : undefined;
  if (content && typeof content.id === "string") return content;
  const said = list(content?.messages).map((m) => text(m.content)).find(Boolean) ?? text(isObject(parsed.error) ? parsed.error.message : undefined) ?? "";
  return fail("CHECKOUT_REFUSED", `The store refused: ${said || `HTTP ${answer.status}`}`);
}

function digitsOf(currency: string): number {
  try {
    return new Intl.NumberFormat("en", { style: "currency", currency }).resolvedOptions().maximumFractionDigits ?? 2;
  } catch {
    return 2;
  }
}

const STATUS: Record<string, CheckoutStatus> = { completed: "paid", complete_in_progress: "ready_to_pay", canceled: "canceled", ready_for_complete: "ready_to_pay", requires_escalation: "ready_to_pay" };

function viewOf(domain: string, endpoint: string, raw: Json): CheckoutView {
  const currency = text(raw.currency, 3) || "USD";
  const unit = 10 ** digitsOf(currency);
  const amountOf = (totals: unknown, type: string) => {
    const found = list(totals).find((t) => t.type === type)?.amount;
    return typeof found === "number" ? found / unit : undefined;
  };
  const methods = list(isObject(raw.fulfillment) ? raw.fulfillment.methods : undefined);
  const groups = methods.flatMap((m) => list(m.groups));
  const shipping = groups.length === 1 ? list(groups[0]!.options).map((o) => ({ id: text(o.id), title: text(o.title), ...(text(o.description) ? { note: text(o.description) } : {}), amount: amountOf(o.totals, "total") ?? 0, isSelected: o.id === groups[0]!.selected_option_id })) : [];
  const total = amountOf(raw.totals, "total");
  if (total === undefined) return fail("CHECKOUT_REFUSED", "The store did not say what it costs.");
  const expiresAt = text(raw.expires_at, 40) || undefined;
  let status = STATUS[text(raw.status, 40)] ?? "incomplete";
  if (status !== "paid" && status !== "canceled" && expiresAt && Date.parse(expiresAt) < Date.now()) status = "expired";
  const missing = list(raw.messages).filter((m) => m.type === "error" && m.code !== "checkout_timed_out").map((m) => text(m.content, 160)).filter(Boolean).slice(0, 8);
  const payUrl = text(raw.continue_url, 2_000);
  const isStores = URL.canParse(payUrl) && new URL(payUrl).protocol === "https:" && [domain, new URL(endpoint).hostname].some((host) => isSameSiteHost(host, new URL(payUrl).hostname));
  const order = isObject(raw.order) && text(raw.order.id) ? { id: text(raw.order.id), ...(text(raw.order.permalink_url, 1_000).startsWith("https:") ? { url: text(raw.order.permalink_url, 1_000) } : {}) } : undefined;
  return {
    ok: true,
    domain,
    checkoutId: String(raw.id),
    status,
    items: list(raw.line_items).map((l) => ({ title: text(isObject(l.item) ? l.item.title : undefined), quantity: Number(l.quantity) || 1, amount: amountOf(l.totals, "total") ?? 0 })),
    amounts: list(raw.totals).filter((t) => t.type !== "total" && typeof t.amount === "number").map((t) => ({ label: text(t.display_text, 80) || text(t.type, 80), amount: Number(t.amount) / unit })),
    total,
    currency,
    includesShipping: groups.some((g) => Boolean(g.selected_option_id)) || (methods.length === 0 && status !== "incomplete"),
    ...(shipping.length > 0 ? { shipping } : {}),
    ...(missing.length > 0 && status === "incomplete" ? { missing } : {}),
    ...(isStores && (status === "incomplete" || status === "ready_to_pay") ? { payUrl } : {}),
    ...(expiresAt ? { expiresAt } : {}),
    ...(order ? { order } : {}),
  };
}

const variantOf = (id: string | number): string => {
  const plain = String(id).trim();
  if (/^\d{4,20}$/.test(plain)) return `gid://shopify/ProductVariant/${plain}`;
  return /^gid:\/\/[\w/-]{4,200}$/.test(plain) ? plain : fail("INVALID_REQUEST", `"${plain.slice(0, 60)}" is no variantId. Take it from search_products or list_variants of this store.`);
};

const clean = (fields: Record<string, string | undefined>): Json => Object.fromEntries(Object.entries(fields).flatMap(([key, value]) => (value?.trim() ? [[key, value.trim().slice(0, 200)]] : [])));

async function guarded(work: () => Promise<CheckoutResult>): Promise<CheckoutResult> {
  try {
    return await work();
  } catch (err) {
    if (err instanceof CheckoutError) return { ok: false, errorCode: err.code, error: err.message, ...err.about };
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, errorCode: /OFFLINE_BLOCKED/.test(message) ? "OFFLINE_BLOCKED" : "CHECKOUT_REFUSED", error: message.slice(0, 300) };
  }
}

/** Asks the store what the items cost in the end, and where the person can pay. Orders and pays nothing. */
export function prepareCheckout(request: CheckoutRequest, opts: CheckoutOptions = {}): Promise<CheckoutResult> {
  return guarded(async () => {
    const domain = normalizeDomain(request.domain);
    if (request.items.length === 0 || request.items.length > 50) fail("INVALID_REQUEST", "Name between 1 and 50 items.");
    const line_items = request.items.map(({ variantId, quantity = 1 }) => {
      if (!Number.isInteger(quantity) || quantity < 1 || quantity > 999) fail("INVALID_REQUEST", "A quantity is a whole number from 1 to 999.");
      return { quantity, item: { id: variantOf(variantId) } };
    });
    const b = request.buyer ?? {};
    const destination = clean({ first_name: b.firstName, last_name: b.lastName, street_address: b.street, extended_address: b.street2, address_locality: b.city, address_region: b.region, postal_code: b.postalCode, address_country: b.country?.toUpperCase(), phone_number: b.phone });
    const hasAddress = Boolean(b.country && (b.postalCode || b.street));
    const buyer = clean({ email: b.email, phone_number: b.phone, first_name: b.firstName, last_name: b.lastName });
    const about: Json = {
      ...(request.currency ? { currency: request.currency.toUpperCase() } : {}),
      ...(Object.keys(buyer).length > 0 ? { buyer } : {}),
      ...(request.discountCode ? { discounts: { codes: [request.discountCode.slice(0, 100)] } } : {}),
    };
    const endpoint = await findEndpoint(domain, opts);
    let raw = await call(endpoint, "create_checkout", { checkout: { ...about, line_items, ...(hasAddress ? { fulfillment: { methods: [{ type: "shipping", destinations: [destination] }] } } : {}) } }, opts);
    // The store works out shipping and tax after its first answer.
    const isWorking = (c: Json) => list(c.messages).some((m) => m.code === "checkout_timed_out") || (hasAddress && !list(isObject(c.fulfillment) ? c.fulfillment.methods : undefined).some((m) => list(m.groups).length > 0) && !["ready_for_complete", "requires_escalation"].includes(String(c.status)));
    const settle = async (c: Json): Promise<Json> => {
      for (let i = 0; i < 5 && isWorking(c); i++) {
        await new Promise((resolve) => setTimeout(resolve, opts.delayMs ?? 1_000));
        c = await call(endpoint, "get_checkout", { id: c.id }, opts);
      }
      return c;
    };
    raw = await settle(raw);
    if (request.shippingId) {
      const methods = list(isObject(raw.fulfillment) ? raw.fulfillment.methods : undefined);
      if (!methods.some((m) => list(m.groups).some((g) => list(g.options).some((o) => o.id === request.shippingId)))) {
        fail("INVALID_REQUEST", "This store has no such shipping for this order. Ask again without shippingId to see what it offers.");
      }
      // The whole order is sent again: what is left out would be taken away.
      raw = await settle(
        await call(
          endpoint,
          "update_checkout",
          {
            id: raw.id,
            checkout: {
              ...about,
              line_items: list(raw.line_items).map((l) => ({ id: l.id, quantity: l.quantity, item: { id: isObject(l.item) ? l.item.id : undefined } })),
              fulfillment: {
                methods: methods.map((m) => ({
                  id: m.id,
                  type: m.type,
                  line_item_ids: m.line_item_ids,
                  destinations: m.destinations,
                  selected_destination_id: m.selected_destination_id,
                  groups: list(m.groups).map((g) => ({ id: g.id, line_item_ids: g.line_item_ids, selected_option_id: list(g.options).some((o) => o.id === request.shippingId) ? request.shippingId : g.selected_option_id })),
                })),
              },
            },
          },
          opts,
        ),
      );
    }
    const view = viewOf(domain, endpoint, raw);
    if (request.maxTotal !== undefined && view.total > request.maxTotal) {
      await call(endpoint, "cancel_checkout", { id: raw.id }, opts).catch(() => undefined);
      fail("CHECKOUT_OVER_LIMIT", `It costs ${view.total} ${view.currency} in the end, more than the ${request.maxTotal} that were allowed. The checkout was closed again.`, { total: view.total, currency: view.currency });
    }
    return view;
  });
}

const idOf = (id: string): string => (/^[\x21-\x7e]{8,600}$/.test(id) ? id : fail("INVALID_REQUEST", "This is no checkoutId."));

/** What became of it: still open, paid (with the order), canceled or too old. Can wait for the person to pay. */
export function readCheckout(domainOrUrl: string, checkoutId: string, wait: { seconds?: number } = {}, opts: CheckoutOptions = {}): Promise<CheckoutResult> {
  return guarded(async () => {
    const domain = normalizeDomain(domainOrUrl);
    const endpoint = await findEndpoint(domain, opts);
    const until = Date.now() + Math.min(Math.max(wait.seconds ?? 0, 0), 300) * 1_000;
    for (;;) {
      const view = viewOf(domain, endpoint, await call(endpoint, "get_checkout", { id: idOf(checkoutId) }, opts));
      const isOver = view.status === "paid" || view.status === "canceled" || view.status === "expired";
      const pause = opts.delayMs ?? 4_000;
      if (isOver || Date.now() + pause > until || opts.signal?.aborted) return view;
      await new Promise((resolve) => setTimeout(resolve, pause));
    }
  });
}

/**
 * Shows the store's own page to the person in the browser they always use, where they are signed in and have their
 * ways to pay, and waits for them. On a computer without a screen the address is given back instead.
 */
export function openCheckout(domainOrUrl: string, checkoutId: string, wait: { seconds?: number } = {}, opts: CheckoutOptions = {}): Promise<CheckoutResult> {
  return guarded(async () => {
    const view = await readCheckout(domainOrUrl, checkoutId, {}, opts);
    if (!view.ok || !view.payUrl) return view;
    if (!opts.open && !canOpenWindow()) return { ...view, wasOpened: false };
    (opts.open ?? openPage)(view.payUrl);
    const after = await readCheckout(domainOrUrl, checkoutId, wait, opts);
    return after.ok ? { ...after, wasOpened: true } : after;
  });
}

export function cancelCheckout(domainOrUrl: string, checkoutId: string, opts: CheckoutOptions = {}): Promise<CheckoutResult> {
  return guarded(async () => {
    const domain = normalizeDomain(domainOrUrl);
    const endpoint = await findEndpoint(domain, opts);
    return viewOf(domain, endpoint, await call(endpoint, "cancel_checkout", { id: idOf(checkoutId) }, opts));
  });
}
