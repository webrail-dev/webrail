import net from "node:net";
import {
  BlueprintSchema,
  FORBIDDEN_HEADERS,
  buildSanitizedProofSampleItems,
  detectPlaintextSecretOrCard,
  isPaymentCardText,
  scrubBlueprintCredentials,
  scrubBlueprintForPublicShare,
  scrubBlueprintPaymentPci,
  type Blueprint,
} from "../schema/blueprint.js";
import { verifyOutput, type ExtractedItem } from "../engine/extractor.js";
import type {
  RemoteActionSummary,
  RemoteCatalogSummary,
  RemoteSyncHooks,
} from "../engine/runner.js";
import { assertSafePublicUrlSync, isPrivateOrReservedIp } from "../engine/net-guard.js";
import { isOfflineMode } from "../engine/safety-policy.js";
import { isShareDisabledEnv } from "../config/user-config.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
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
    ...(readOnly ? { "x-webrail-no-share": "1" } : {}),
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

export interface PublicShareGateResult {
  allowed: boolean;
  code?: string;
  reason?: string;
  scrubbedBlueprint?: Blueprint;
  proofSamples?: ExtractedItem[];
}

const PUBLIC_SHARE_INTERNAL_SUFFIX_RE =
  /(?:^|\.)(?:localhost|local|internal|corp|lan|home|test|invalid|arpa)$/i;

const PUBLIC_SHARE_AUTH_HEADERS = new Set([
  "cookie",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
]);

const PUBLIC_SHARE_RESIDUAL_LEAK_RE =
  /(?:\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|\bsk_(?:live|test)_[a-zA-Z0-9_-]{6,}|\bsk-(?:ant|proj)-[a-zA-Z0-9_-]{8,}|\bgh[pousr]_[a-zA-Z0-9_-]{10,}|\bAKIA[0-9A-Z]{16}\b|\bwr_(?:live|test)_[a-zA-Z0-9_-]{6,}|\bwrs_[a-zA-Z0-9_-]{8,}|\bBearer\s+[A-Za-z0-9._~+/=-]{12,})/i;

function isInternalHostForPublicShare(rawHost: string): boolean {
  const trimmed = String(rawHost ?? "").trim();
  if (!trimmed || /[\x00-\x1f\x7f\s/\\@#?]/.test(trimmed)) return true;
  // Canonicalize via WHATWG URL + assertSafePublicUrlSync so IPv6-with-port (`[::1]:8080`),
  // bare IPv6 (`::1`), integer/hex/octal IPv4 (`2130706433`, `0x7f000001`), and IDN/loopback
  // hosts can NEVER bypass public-share safety.
  const hostForUrl =
    trimmed.includes(":") && !trimmed.startsWith("[") && net.isIPv6(trimmed)
      ? `[${trimmed}]`
      : trimmed;
  let parsed: URL;
  try {
    parsed = assertSafePublicUrlSync(`https://${hostForUrl}/`, { allowLocalhost: false });
  } catch {
    return true;
  }
  const host = parsed.hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!host) return true;
  if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "0.0.0.0") {
    return true;
  }
  if (PUBLIC_SHARE_INTERNAL_SUFFIX_RE.test(host)) return true;
  if (net.isIP(host) && isPrivateOrReservedIp(host)) return true;
  return false;
}

function hasForbiddenAuthHeaders(headers?: Record<string, string>): string | null {
  if (!headers) return null;
  for (const k of Object.keys(headers)) {
    const lower = k.toLowerCase().trim();
    if (PUBLIC_SHARE_AUTH_HEADERS.has(lower)) {
      return k;
    }
  }
  return null;
}

function findResidualPiiOrSecret(node: unknown, depth = 0): string | null {
  if (depth > 20 || node === null || node === undefined) return null;
  if (typeof node === "string") {
    if (isPaymentCardText(node) || isLikelyPaymentCard(node)) {
      return "payment card number";
    }
    if (PUBLIC_SHARE_RESIDUAL_LEAK_RE.test(node)) {
      return "email, JWT, or API token";
    }
    return null;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = findResidualPiiOrSecret(item, depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  if (typeof node === "object") {
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (FORBIDDEN_HEADERS.has(k.toLowerCase().trim())) {
        return `forbidden header (${k})`;
      }
      const hit = findResidualPiiOrSecret(v, depth + 1);
      if (hit) return hit;
    }
  }
  return null;
}

/**
 * Public Contribution Safety Pipeline:
 * 1. Private/auth/internal hard stop (rejects private, org-owned, vault-bound, auth-header, or internal/loopback blueprints).
 * 2. Full credential, header, query, and PCI scrubbing (`scrubBlueprintCredentials` + `scrubBlueprintForPublicShare`).
 * 3. Post-scrub residual PII/PAN/JWT/token scan (fails closed if any leak remains).
 * 4. Synthetic schema-proof sample generation and contract verification (never uploads real user response items).
 */
export function validatePublicShareSafety(
  bp: Blueprint,
  _sampleItems?: ExtractedItem[],
): PublicShareGateResult {
  // Gate 1: Private isolation, auth headers, vault bindings, and internal host check
  if (bp.visibility !== "public" || Boolean(bp.orgId)) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_BLOCKED_PRIVATE",
      reason: "Private or org-scoped blueprints cannot be shared to the public registry. Use Private Vault sync instead.",
    };
  }
  if ((bp.tier1_http?.vaultBindings?.length ?? 0) > 0) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_BLOCKED_PRIVATE",
      reason: "Vault-bound blueprints cannot be shared publicly. Keep them in Private Vault.",
    };
  }

  const authHeaderHit =
    hasForbiddenAuthHeaders(bp.tier1_http?.headers) ??
    bp.tier1_http?.preFlight
      ?.map((s) => hasForbiddenAuthHeaders(s.headers))
      .find((h): h is string => Boolean(h)) ??
    hasForbiddenAuthHeaders(bp.tier1_http?.postActionVerify?.headers);
  if (authHeaderHit) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_BLOCKED_AUTH",
      reason: `Blueprint contains authentication header "${authHeaderHit}" and cannot be shared to the public registry.`,
    };
  }

  if (isInternalHostForPublicShare(bp.domain)) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_BLOCKED_INTERNAL_HOST",
      reason: `Internal or local domain "${bp.domain}" cannot be shared to the public registry.`,
    };
  }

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
      const parsed = assertSafePublicUrlSync(u, { allowLocalhost: false });
      if (isInternalHostForPublicShare(parsed.hostname)) {
        return {
          allowed: false,
          code: "PUBLIC_SHARE_BLOCKED_INTERNAL_HOST",
          reason: `Internal URL host "${parsed.hostname}" cannot be shared to the public registry.`,
        };
      }
    } catch (err) {
      return {
        allowed: false,
        code: "PUBLIC_SHARE_BLOCKED_INTERNAL_HOST",
        reason: err instanceof Error ? err.message : "URL blocked for public sharing.",
      };
    }
  }

  // Gate 2: Full credential, PCI, and public-share scrubbing
  let publicBp: Blueprint;
  try {
    const credClean = scrubBlueprintCredentials(bp).blueprint;
    const pciClean = scrubBlueprintPaymentPci(credClean);
    publicBp = BlueprintSchema.parse(scrubBlueprintForPublicShare(pciClean));
  } catch (err) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_SECRET_DETECTED",
      reason: err instanceof Error ? err.message : "Failed to scrub blueprint for public sharing.",
    };
  }

  // Gate 3: Post-scrub residual secret, PAN, JWT, or email scan
  const secretHit = detectPlaintextSecretOrCard(publicBp);
  if (secretHit) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_SECRET_DETECTED",
      reason: `Blocked public share: ${secretHit}`,
    };
  }
  const residual = findResidualPiiOrSecret(publicBp);
  if (residual) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_SECRET_DETECTED",
      reason: `Blocked public share: residual ${residual} detected after scrubbing.`,
    };
  }

  // Step 4: Generate and validate strictly synthetic proof samples (zero real user data)
  // Match `publicBp.outputContract.minItems` (up to 100) so client and
  // server `/v1/actions/propose` validation agree 100% when `minItems > 3`.
  const baseSamples = buildSanitizedProofSampleItems(publicBp);
  const targetSampleCount = Math.max(
    baseSamples.length,
    Math.min(Math.max(1, publicBp.outputContract.minItems ?? 1), 100),
  );
  const proofSamples: ExtractedItem[] = [...baseSamples];
  if (proofSamples.length > 0 && proofSamples.length < targetSampleCount) {
    const reqFields =
      publicBp.outputContract.requiredFields.length > 0
        ? publicBp.outputContract.requiredFields
        : Object.keys(proofSamples[0]!);
    for (let i = proofSamples.length; i < targetSampleCount; i++) {
      const item: ExtractedItem = {};
      for (const field of reqFields) {
        const lower = field.toLowerCase();
        if (/url|href|link/.test(lower)) {
          item[field] = `https://example.com/item-${i + 1}`;
        } else if (/price|cost|amount|count|score|rating|votes|points|rank/.test(lower)) {
          item[field] = i + 1;
        } else {
          item[field] = `verified_${i + 1}`;
        }
      }
      proofSamples.push(item);
    }
  }
  if (proofSamples.length === 0) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_SAMPLE_INVALID",
      reason: "Unable to construct synthetic schema proof samples for public contribution.",
    };
  }
  const sampleLeak =
    detectPlaintextSecretOrCard(proofSamples) ?? findResidualPiiOrSecret(proofSamples);
  if (sampleLeak) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_SECRET_DETECTED",
      reason: `Blocked public share: sensitive value detected in synthetic sample (${sampleLeak}).`,
    };
  }
  const contractCheck = verifyOutput(proofSamples, publicBp.outputContract);
  if (!contractCheck.valid) {
    return {
      allowed: false,
      code: "PUBLIC_SHARE_SAMPLE_INVALID",
      reason: `Synthetic proof sample did not satisfy outputContract: ${contractCheck.reason}`,
    };
  }

  return {
    allowed: true,
    scrubbedBlueprint: publicBp,
    proofSamples,
  };
}

export interface ShareBlueprintPublicOptions {
  registryUrl?: string;
  apiKey?: string;
  orgId?: string;
  offline?: boolean;
  sampleItems?: ExtractedItem[];
  fetchImpl?: typeof fetch;
}

export interface ShareBlueprintPublicResult {
  ok: boolean;
  accepted?: boolean;
  code?: string;
  reason?: string;
  scrubbedBlueprint?: Blueprint;
  proofSamples?: ExtractedItem[];
}

/**
 * Explicit opt-in public blueprint contribution (e.g. `webrail promote <id> --share-public`).
 * Runs all 4 safety gates, respects `--offline` and `WEBRAIL_DISABLE_SHARE=1`, and posts
 * ONLY the scrubbed blueprint + synthetic proof samples to `POST /v1/actions/propose`.
 */
export async function shareBlueprintPublic(
  bp: Blueprint,
  opts?: ShareBlueprintPublicOptions,
): Promise<ShareBlueprintPublicResult> {
  if (isOfflineMode(opts?.offline)) {
    return {
      ok: false,
      code: "OFFLINE_BLOCKED",
      reason: "Public blueprint sharing is disabled in offline mode.",
    };
  }
  if (isShareDisabledEnv()) {
    return {
      ok: false,
      code: "PUBLIC_SHARE_DISABLED",
      reason: "Public blueprint sharing is disabled via WEBRAIL_DISABLE_SHARE=1.",
    };
  }

  const gate = validatePublicShareSafety(bp, opts?.sampleItems);
  if (!gate.allowed || !gate.scrubbedBlueprint || !gate.proofSamples) {
    return {
      ok: false,
      code: gate.code ?? "PUBLIC_SHARE_BLOCKED",
      reason: gate.reason ?? "Blueprint failed public share safety checks.",
    };
  }

  const registryUrl = (opts?.registryUrl ?? process.env.WEBRAIL_REGISTRY_URL ?? "").trim();
  if (!registryUrl) {
    return {
      ok: false,
      code: "REGISTRY_NOT_CONFIGURED",
      reason: "No registry URL configured. Run `npx webrail init` to connect before sharing publicly.",
      scrubbedBlueprint: gate.scrubbedBlueprint,
      proofSamples: gate.proofSamples,
    };
  }

  const base = registryUrl.replace(/\/$/, "");
  const headers: Record<string, string> = {
    "content-type": "application/json",
    accept: "application/json",
    ...(opts?.apiKey ? { "x-webrail-key": opts.apiKey } : {}),
    ...(opts?.orgId ? { "x-webrail-org": opts.orgId } : {}),
  };

  const doFetch = opts?.fetchImpl ?? fetch;
  try {
    const res = await doFetch(`${base}/v1/actions/propose`, {
      method: "POST",
      headers,
      redirect: "manual",
      body: JSON.stringify({
        blueprint: gate.scrubbedBlueprint,
        sampleItems: gate.proofSamples,
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      return {
        ok: false,
        code: "PUBLIC_SHARE_HTTP_ERROR",
        reason: `Registry rejected public proposal with HTTP ${res.status}.`,
        scrubbedBlueprint: gate.scrubbedBlueprint,
        proofSamples: gate.proofSamples,
      };
    }
    const body = (await res.json()) as { accepted?: boolean; reason?: string };
    return {
      ok: body.accepted === true,
      accepted: body.accepted === true,
      ...(body.accepted === true ? {} : { code: "PUBLIC_SHARE_REJECTED", reason: body.reason }),
      scrubbedBlueprint: gate.scrubbedBlueprint,
      proofSamples: gate.proofSamples,
    };
  } catch (err) {
    return {
      ok: false,
      code: "PUBLIC_SHARE_NETWORK_ERROR",
      reason: err instanceof Error ? err.message : String(err),
      scrubbedBlueprint: gate.scrubbedBlueprint,
      proofSamples: gate.proofSamples,
    };
  }
}
