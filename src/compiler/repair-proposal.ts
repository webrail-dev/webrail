import { buildRequestUrl } from "../engine/extractor.js";
import { sanitizeBlueprint, type Blueprint } from "../schema/blueprint.js";

/** The page answered, but the saved action no longer matches it. Blocks, outages and logins are not that. */
export const PAGE_CHANGED_RE = /Schema verification failed|\bHTTP\s*(?:404|410)\b/i;

function rootHost(raw: string): string {
  try {
    const host = new URL(raw.replace(/\{\{[^}]+\}\}/g, "x")).hostname.toLowerCase();
    return host.replace(/^www\./, "");
  } catch {
    return "";
  }
}

/** Pages worth re-reading for a broken action: where its browser recipe starts, then its own request URL. */
export function repairUrls(broken: Blueprint, params: Record<string, string | number | boolean>): string[] {
  const urls: string[] = [];
  const goto = broken.tier2_dom?.steps.find((s) => s.action === "goto");
  if (goto && goto.action === "goto") {
    urls.push(buildRequestUrl(goto.urlTemplate, undefined, params));
  }
  if (broken.tier1_http) {
    urls.push(buildRequestUrl(broken.tier1_http.urlTemplate, broken.tier1_http.queryParams, params));
  }
  return Array.from(new Set(urls.filter((u) => /^https?:\/\//i.test(u) && !u.includes("{{"))));
}

/** Discovery always names its search input `query`; keep the name existing callers already use. */
function renameQueryInput(proposal: Blueprint, inputName: string): Blueprint {
  if (inputName === "query" || !proposal.tier1_http) return proposal;
  const rename = (v: string) => v.replace(/\{\{\s*query\s*\}\}/g, `{{${inputName}}}`);
  const t1 = proposal.tier1_http;
  return {
    ...proposal,
    tier1_http: {
      ...t1,
      urlTemplate: rename(t1.urlTemplate),
      ...(t1.queryParams
        ? { queryParams: Object.fromEntries(Object.entries(t1.queryParams).map(([k, v]) => [k, rename(v)])) }
        : {}),
    },
  };
}

export function lostFields(names: string[]): string {
  return `the new version would lose: ${names.join(", ")}`;
}

/**
 * Turns a fresh proposal into the next version of an existing action, or explains why it must not be.
 * Callers keep the same id, inputs and output contract, and never silently lose a field they had.
 */
export function buildRepairedBlueprint(
  broken: Blueprint,
  proposal: Blueprint,
): { ok: true; blueprint: Blueprint; carriedFields: string[] } | { ok: false; reason: string } {
  if (!proposal.tier1_http) return { ok: false, reason: "no direct request found" };
  if (rootHost(proposal.tier1_http.urlTemplate) !== rootHost(broken.tier1_http?.urlTemplate ?? "")) {
    return { ok: false, reason: "the new request goes to a different host" };
  }
  const inputNames = Object.keys(broken.inputs).filter((k) => k !== "limit");
  if (inputNames.length > 1) {
    return { ok: false, reason: "actions with several inputs need a person to review" };
  }
  let next = inputNames[0] ? renameQueryInput(proposal, inputNames[0]) : proposal;
  const template = `${next.tier1_http!.urlTemplate} ${Object.values(next.tier1_http!.queryParams ?? {}).join(" ")}`;
  if (inputNames[0] && !template.includes(`{{${inputNames[0]}}}`)) {
    return { ok: false, reason: `the new request ignores the "${inputNames[0]}" input` };
  }
  // Discovery finds the list and its common fields. Keep the action's own rules for the rest; the live
  // check then has to show that they still return a value.
  const oldFields = broken.tier1_http?.fields ?? {};
  const carriedFields = Object.keys(oldFields)
    .filter((f) => !next.tier1_http!.fields?.[f])
    .sort();
  if (carriedFields.length > 0) {
    if (next.tier1_http!.responseType !== broken.tier1_http?.responseType) {
      return { ok: false, reason: lostFields(carriedFields) };
    }
    const kept = Object.fromEntries(carriedFields.map((f) => [f, oldFields[f]!]));
    next = { ...next, tier1_http: { ...next.tier1_http!, fields: { ...next.tier1_http!.fields, ...kept } } };
  }
  return {
    ok: true,
    carriedFields,
    // Everything the action already is (owner, visibility, inputs, contract) stays; only the request changes.
    blueprint: sanitizeBlueprint({
      ...broken,
      description: broken.description || next.description,
      tier1_http: next.tier1_http,
      version: broken.version + 1,
      source: "healed",
      telemetry: {
        ...broken.telemetry,
        heals: (broken.telemetry?.heals ?? 0) + 1,
        preferredMode: "direct",
        directFailStreak: 0,
        lastVerifiedAt: new Date().toISOString(),
      },
      updatedAt: new Date().toISOString(),
    }),
  };
}

/**
 * A page often holds several lists that all look right. The replacement is the same list only if it still
 * returns at least half of the records the action returned when it last worked.
 */
export function returnsSameList(before: string[], after: string[]): boolean {
  if (before.length === 0 || after.length === 0) return false;
  const known = new Set(before);
  const shared = new Set(after.filter((key) => known.has(key))).size;
  return shared / known.size >= 0.5;
}
