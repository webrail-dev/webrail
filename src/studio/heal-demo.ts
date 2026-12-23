import { discoverTier15Http } from "../compiler/tier15-discovery.js";
import { buildRequestUrl, extractFromHtml, verifyOutput, type ExtractedItem } from "../engine/extractor.js";
import { executeHttp } from "../engine/http-client.js";
import { describeActionChange, summarizeActionChange, type ActionChange } from "../schema/action-change.js";
import { sanitizeBlueprint, type Blueprint } from "../schema/blueprint.js";
import { AP402_PORTAL_PATH, escapeHtml, renderAp402PortalForm } from "./inspect-helpers.js";

/**
 * Self-heal demo on the built-in Form AP-402 portal. The portal really changes its address and markup
 * in between, and the same code that reads, checks and learns pages everywhere else notices and repairs
 * the saved action. Everything runs over this machine's own loopback address.
 */
const PAGES = { before: "/demo/ap402/recent", after: "/demo/ap402/invoices" } as const;
const INTENT = "list_invoices";
const LIMIT = 6;

const INVOICES: ReadonlyArray<readonly [vendor: string, number: string, amount: string]> = [
  ["Northwind Traders", "INV-1042", "1,280.00"],
  ["Blue Harbor Freight", "INV-1041", "415.50"],
  ["Cedar Office Supply", "INV-1040", "96.20"],
  ["Atlas Legal", "INV-1039", "3,900.00"],
  ["Juniper Catering", "INV-1038", "742.75"],
  ["Summit IT Services", "INV-1037", "2,150.00"],
];

/** The form with the list of recent invoices below it, in the old and the new design. */
function renderRecentInvoices(design: keyof typeof PAGES, csrfToken: string): string {
  const entries = INVOICES.map(([vendor, number, amount]) => {
    const link = `<a href="${AP402_PORTAL_PATH}/invoice/${number}">${escapeHtml(vendor)}</a>`;
    return design === "before"
      ? `<li class="entry"><h3>${link}</h3><span class="price">$${amount}</span></li>`
      : `<article class="invoice-card"><h2 class="supplier">${link}</h2><p class="total-price">$${amount}</p></article>`;
  }).join("");
  const list = design === "before" ? `<ul>${entries}</ul>` : `<section>${entries}</section>`;
  return renderAp402PortalForm({ csrfToken, runToken: "" }).replace(
    "</form></div>",
    `</form></div><div class="wrap"><h1>Recent invoices</h1>${list}</div>`,
  );
}

export interface HealDemoResult {
  ok: boolean;
  error?: string;
  healRun: { ok: boolean; healed: boolean; version: number; latencyMs: number; items: ExtractedItem[]; error?: string };
  postHealRun: { ok: boolean; mode: "direct"; latencyMs: number; items: ExtractedItem[]; error?: string };
  repair?: {
    change: ActionChange;
    whatChanged: string;
    /** Why the saved action stopped being accepted. */
    failure: string;
    itemsBefore: ExtractedItem[];
    /** What the saved action still found on the changed page. */
    itemsBroken: ExtractedItem[];
    itemsAfter: ExtractedItem[];
  };
}

interface ReadOutcome {
  ok: boolean;
  items: ExtractedItem[];
  latencyMs: number;
  reason: string;
}

export class HealDemo {
  private redesigned = false;
  private queue: Promise<unknown> = Promise.resolve();

  /** The portal page for a path of this demo, or null for any other path. */
  respond(pathname: string, csrfToken: string): { redirect: string } | { html: string } | null {
    if (pathname === PAGES.before) {
      return this.redesigned ? { redirect: PAGES.after } : { html: renderRecentInvoices("before", csrfToken) };
    }
    return pathname === PAGES.after ? { html: renderRecentInvoices("after", csrfToken) } : null;
  }

  /** One at a time: the portal has only one design at any moment. */
  run(port: number, policyCheck?: (url: string, kind: "read" | "write") => void): Promise<HealDemoResult> {
    const result = this.queue.then(() => this.breakAndRepair(port, policyCheck));
    this.queue = result.catch(() => {});
    return result;
  }

  private async breakAndRepair(
    port: number,
    policyCheck?: (url: string, kind: "read" | "write") => void,
  ): Promise<HealDemoResult> {
    const target = {
      url: `http://127.0.0.1:${port}${PAGES.before}`,
      intent: INTENT,
      limit: LIMIT,
      // Only ever this address, which Studio itself serves.
      allowLocalhost: true,
      policyCheck,
    };
    const fail = (error: string, version = 1): HealDemoResult => ({
      ok: false,
      error,
      healRun: { ok: false, healed: false, version, latencyMs: 0, items: [], error },
      postHealRun: { ok: false, mode: "direct", latencyMs: 0, items: [] },
    });
    this.redesigned = false;
    try {
      const learned = await discoverTier15Http(target);
      if (!learned.blueprint) return fail(learned.summary);
      const saved = learned.blueprint;
      const before = await this.read(saved, saved);
      if (!before.ok) return fail(before.reason);

      this.redesigned = true;
      const started = performance.now();
      const broken = await this.read(saved, saved);
      if (broken.ok) return fail("The saved action still works, so there was nothing to repair.");

      const relearned = await discoverTier15Http(target);
      if (!relearned.blueprint) return fail(relearned.summary);
      const repaired = sanitizeBlueprint({
        ...relearned.blueprint,
        version: saved.version + 1,
        source: "healed",
        outputContract: saved.outputContract,
      });
      const healMs = Math.max(1, Math.round(performance.now() - started));
      const after = await this.read(repaired, saved);
      const change = describeActionChange(saved, repaired);
      return {
        ok: after.ok,
        ...(after.ok ? {} : { error: after.reason }),
        healRun: { ok: true, healed: true, version: repaired.version, latencyMs: healMs, items: relearned.items },
        postHealRun: { ok: after.ok, mode: "direct", latencyMs: after.latencyMs, items: after.items },
        repair: {
          change,
          whatChanged: summarizeActionChange(change),
          failure: broken.reason,
          itemsBefore: before.items,
          itemsBroken: broken.items,
          itemsAfter: after.items,
        },
      };
    } finally {
      this.redesigned = false;
    }
  }

  /** Runs a saved action and checks the answer against what the original action promised. */
  private async read(action: Blueprint, promised: Blueprint): Promise<ReadOutcome> {
    const t1 = action.tier1_http!;
    const res = await executeHttp({
      url: buildRequestUrl(t1.urlTemplate, t1.queryParams, { limit: LIMIT }),
      method: "GET",
      headers: t1.headers ?? {},
      impersonate: "none",
      timeoutMs: 5_000,
      enforcePublicHost: false,
      coalesce: false,
    });
    const items = extractFromHtml(
      res.body,
      t1.itemSelector ?? "",
      t1.fallbackItemSelectors,
      t1.fields,
      res.finalUrl,
      LIMIT,
      t1.dedupeBy,
    );
    const check = verifyOutput(items, promised.outputContract, LIMIT);
    return { ok: check.valid, items, latencyMs: Math.max(1, res.latencyMs), reason: check.reason ?? "no records found" };
  }
}
