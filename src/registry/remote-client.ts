import {
  BlueprintSchema,
  buildSanitizedProofSampleItems,
  scrubBlueprintCredentials,
  scrubBlueprintForPublicShare,
  type Blueprint,
} from "../schema/blueprint.js";
import type { ExtractedItem } from "../engine/extractor.js";
import type {
  RemoteActionSummary,
  RemoteCatalogSummary,
  RemoteSyncHooks,
} from "../engine/runner.js";
import { assertSafePublicUrlSync } from "../engine/net-guard.js";
import { normalizeDomain } from "./store.js";

function verifyPulledBlueprintSafety(
  bp: Blueprint,
  expectedDomain: string,
  expectedIntent: string,
): boolean {
  if (normalizeDomain(bp.domain) !== normalizeDomain(expectedDomain)) return false;
  if (bp.intent !== expectedIntent) return false;
  const allowLocal =
    process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
  const urls: string[] = [];
  if (bp.tier1_http?.urlTemplate) urls.push(bp.tier1_http.urlTemplate);
  for (const pf of bp.tier1_http?.preFlight ?? []) urls.push(pf.urlTemplate);
  if (bp.tier1_http?.postActionVerify?.urlTemplate) {
    urls.push(bp.tier1_http.postActionVerify.urlTemplate);
  }
  if (bp.tier1_http?.checkoutHandoffUrlTemplate) {
    urls.push(bp.tier1_http.checkoutHandoffUrlTemplate);
  }
  for (const step of bp.tier2_dom?.steps ?? []) {
    if (step.action === "goto") urls.push(step.urlTemplate);
  }
  for (const u of urls) {
    try {
      assertSafePublicUrlSync(u, { allowLocalhost: allowLocal });
    } catch {
      return false;
    }
  }
  return true;
}

export function createRemoteSyncHooks(
  registryUrl: string,
  apiKey?: string,
  orgId?: string,
  opts?: { readOnly?: boolean },
): RemoteSyncHooks {
  const base = registryUrl.replace(/\/$/, "");
  const readOnly = opts?.readOnly === true;
  const authHeaders: Record<string, string> = {
    ...(apiKey ? { "x-webrail-key": apiKey } : {}),
    ...(orgId ? { "x-webrail-org": orgId } : {}),
  };

  return {
    async pull(domain: string, intent: string): Promise<Blueprint | null> {
      const url = `${base}/v1/actions/${encodeURIComponent(normalizeDomain(domain))}/${encodeURIComponent(intent)}`;
      let lastErr: unknown;
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const res = await fetch(url, {
            headers: { accept: "application/json", ...authHeaders },
            redirect: "manual",
            signal: AbortSignal.timeout(12_000),
          });
          if (res.status === 404) return null;
          if (res.status >= 500 && attempt === 0) {
            lastErr = new Error(`Registry HTTP ${res.status}`);
            continue;
          }
          if (!res.ok) {
            throw new Error(`Registry returned HTTP ${res.status}`);
          }
          const payload = (await res.json()) as { blueprint?: unknown };
          if (!payload.blueprint) return null;
          const parsed = BlueprintSchema.parse(payload.blueprint);
          if (!verifyPulledBlueprintSafety(parsed, domain, intent)) {
            return null;
          }
          return parsed;
        } catch (err) {
          lastErr = err;
          if (attempt === 0) continue;
        }
      }
      throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
    },

    async list(filter?: {
      domain?: string;
      intent?: string;
      query?: string;
      limit?: number;
      offset?: number;
      includeInputs?: boolean;
    }): Promise<RemoteActionSummary[]> {
      const qs = new URLSearchParams();
      if (filter?.domain) qs.set("domain", normalizeDomain(filter.domain));
      if (filter?.intent) qs.set("intent", filter.intent);
      if (filter?.query) qs.set("q", filter.query);
      if (filter?.limit !== undefined) qs.set("limit", String(filter.limit));
      if (filter?.offset !== undefined && filter.offset > 0) {
        qs.set("offset", String(filter.offset));
      }
      if (filter?.includeInputs) qs.set("includeInputs", "1");
      const qStr = qs.toString();
      const url = `${base}/v1/actions${qStr ? `?${qStr}` : ""}`;
      const res = await fetch(url, {
        headers: { accept: "application/json", ...authHeaders },
        redirect: "manual",
        signal: AbortSignal.timeout(8000),
      });
      if (!res.ok) return [];
      const payload = (await res.json()) as { actions?: RemoteActionSummary[] };
      return Array.isArray(payload.actions) ? payload.actions : [];
    },

    async summary(): Promise<RemoteCatalogSummary | null> {
      const url = `${base}/v1/actions?summary=1`;
      const res = await fetch(url, {
        headers: { accept: "application/json", ...authHeaders },
        redirect: "manual",
        signal: AbortSignal.timeout(8000),
      });
      if (!res.ok) return null;
      const payload = (await res.json()) as Partial<RemoteCatalogSummary> & {
        totalSites?: number;
        totalActions?: number;
      };
      if (typeof payload.totalActions !== "number") return null;
      return {
        totalSites: payload.totalSites ?? 0,
        totalActions: payload.totalActions,
        topDomains: Array.isArray(payload.topDomains) ? payload.topDomains : [],
        categories: Array.isArray(payload.categories) ? payload.categories : [],
      };
    },

    ...(readOnly
      ? {}
      : {
          async push(
            bp: Blueprint,
            sampleItems: ExtractedItem[],
          ): Promise<boolean> {
            const url = `${base}/v1/actions/propose`;
            const scrubbedBp = scrubBlueprintForPublicShare(bp);
            const safeSamples =
              sampleItems.length > 0 ? buildSanitizedProofSampleItems(scrubbedBp) : [];
            const res = await fetch(url, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                accept: "application/json",
                ...authHeaders,
              },
              redirect: "manual",
              body: JSON.stringify({ blueprint: scrubbedBp, sampleItems: safeSamples }),
              signal: AbortSignal.timeout(8000),
            });
            if (!res.ok) return false;
            const body = (await res.json()) as { accepted?: boolean };
            return body.accepted === true;
          },

          async pushPrivate(bp: Blueprint): Promise<boolean> {
            if (!apiKey) return false;
            const url = `${base}/v1/actions/private`;
            const scrubbedPrivate = scrubBlueprintCredentials({
              ...bp,
              visibility: "private",
            }).blueprint;
            const res = await fetch(url, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                accept: "application/json",
                ...authHeaders,
              },
              redirect: "manual",
              body: JSON.stringify({ blueprint: { ...scrubbedPrivate, visibility: "private" } }),
              signal: AbortSignal.timeout(8000),
            });
            if (!res.ok) return false;
            const body = (await res.json()) as { ok?: boolean };
            return body.ok === true;
          },

          async reportMiss(
            domain: string,
            intent: string,
            reason = "blueprint_not_found",
          ): Promise<void> {
            const url = `${base}/v1/telemetry/miss`;
            await fetch(url, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                accept: "application/json",
                ...authHeaders,
              },
              redirect: "manual",
              body: JSON.stringify({
                domain: normalizeDomain(domain),
                intent,
                reason,
              }),
              signal: AbortSignal.timeout(3000),
            }).catch(() => {});
          },
        }),
  };
}
