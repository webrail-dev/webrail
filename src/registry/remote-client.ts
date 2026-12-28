import { withoutRest } from "../engine/rest-of-page.js";
import net from "node:net";
import { isDeepStrictEqual } from "node:util";
import {
  BlueprintSchema,
  FORBIDDEN_HEADERS,
  buildSanitizedProofSampleItems,
  detectPlaintextSecretOrCard,
  isPaymentCardText,
  isSensitiveParamKey,
  scrubBlueprintCredentials,
  scrubBlueprintForPublicShare,
  scrubBlueprintPaymentPci,
  type Blueprint,
} from "../schema/blueprint.js";
import { verifyOutput, type ExtractedItem } from "../engine/extractor.js";
import type {
  ContributionReceipt,
  RemoteActionSummary,
  RemoteCatalogSummary,
  RemoteSyncHooks,
} from "../engine/runner.js";
import { collectBlueprintUrlTemplates, findUnboundBlueprintHost } from "../engine/host-binding.js";
import {
  assertSafePublicUrlSync,
  isLocalhostAllowedByEnv,
  isPrivateOrReservedIp,
} from "../engine/net-guard.js";
import { isUsualNextPage } from "../engine/paging.js";
import { isMadeInOwnChrome } from "../engine/own-chrome.js";
import { RUNTIME_PLACEHOLDERS, withoutPlaceholders } from "../engine/request-shape.js";
import { isOfflineMode } from "../engine/safety-policy.js";
import { isShareDisabledEnv } from "../config/user-config.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import { guardSyncHooks, isPublicAddress, scopeFromName } from "./address-scope.js";
import { normalizeDomain } from "./store.js";

function verifyPulledBlueprintSafety(
  bp: Blueprint,
  expectedDomain: string,
  expectedIntent: string,
): boolean {
  if (normalizeDomain(bp.domain) !== normalizeDomain(expectedDomain)) return false;
  if (bp.intent !== expectedIntent) return false;
  const allowLocal = isLocalhostAllowedByEnv();
  // A shared blueprint only ever talks to its own site. Private ones belong to the caller's org and
  // are checked again at run time whenever a login or secret is used.
  if (bp.visibility !== "private" && findUnboundBlueprintHost(bp)) {
    return false;
  }
  const urls = collectBlueprintUrlTemplates(bp);
  for (const u of urls) {
    try {
      assertSafePublicUrlSync(u, { allowLocalhost: allowLocal });
    } catch {
      return false;
    }
  }
  return true;
}

async function readContributionReceipt(res: Response): Promise<ContributionReceipt> {
  const body = (await res.json().catch(() => ({}))) as {
    accepted?: boolean;
    status?: string;
    reason?: string;
  };
  const reason = typeof body.reason === "string" ? body.reason : undefined;
  if (!res.ok) return { status: "not_shared", reason: reason ?? `Registry returned HTTP ${res.status}.` };
  switch (body.status) {
    case "repaired":
    case "already_covered":
    case "pending_verification":
    case "pending_review":
      return { status: body.status, ...(reason ? { reason } : {}) };
    case "pending_quorum":
      return { status: "pending_verification", reason: "Waiting for a second contributor." };
    default:
      return body.accepted === true
        ? { status: "published" }
        : { status: "not_shared", reason: reason ?? "The registry did not accept the action." };
  }
}

/**
 * Offers a freshly compiled public action to the shared catalog and says what happened to it.
 * Never throws: sharing must not affect the compile result.
 */
export async function contributePublicAction(
  saved: Blueprint,
  sync: RemoteSyncHooks | undefined,
  opts: { verifiedDirect: boolean; autoProvisioned: boolean; optedOut: boolean },
): Promise<ContributionReceipt | undefined> {
  if (saved.visibility !== "public" || !opts.verifiedDirect) return undefined;
  if (opts.optedOut) return { status: "not_shared", reason: "Sharing is turned off." };
  if (opts.autoProvisioned) {
    return {
      status: "not_shared",
      reason:
        "Saved on this machine only. Run `npx webrail init` to share public actions with other users.",
    };
  }
  if (!sync?.share) return undefined;
  return sync.share(saved, buildSanitizedProofSampleItems(saved)).catch(
    (err: unknown): ContributionReceipt => ({
      status: "not_shared",
      reason: `Could not reach the registry: ${err instanceof Error ? err.message : String(err)}`,
    }),
  );
}

/** Address parts after which sites put what was searched for: `/search/red-shoes`, `/job-search/nurse`. */
const SEARCH_SEGMENT_RE =
  /(?<!re)search|^(?:s|q|find|query|results?|keywords?|tags?|topics?|suche|suchen|recherche|buscar?|busqueda|pesquisa|cerca|ricerca|zoeken|sok|szukaj)$/i;
/** The site's own words in the same place: `/search/suggest.json`, `/search/v2`. Anything else was typed. */
const ENDPOINT_SEGMENT_RE =
  /^(?:v?\d{1,3}|api|index|all|search|suggest(?:ions)?|autocomplete|results?|items?|products?|articles?|posts?|jobs?|collections?|listings?|repositories|users?|stores?|catalog|graphql|query|lists?|authors?|books?|companies|people|images?|videos?|news|events?|topics?|pages?|top|new|latest|popular|trending|recent|rss|feed)(?:\.(?:json|html?|php|aspx?|jsp|xml))?$/i;

const wordsOf = (value: string): string => value.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();

/** What a person would read: also undoes double encoding and `+` for a space. */
function decodePart(part: string): string {
  let text = part;
  for (let pass = 0; pass < 3 && text.includes("%"); pass++) {
    try {
      text = decodeURIComponent(text);
    } catch {
      break;
    }
  }
  return text.replace(/\+/g, " ");
}

function isLoginHeader(name: string): boolean {
  const lower = name.toLowerCase().trim();
  return FORBIDDEN_HEADERS.has(lower) || isSensitiveParamKey(lower);
}

/** True when the fixed part of a request repeats something the user probably typed. */
function holdsTypedText(bp: Blueprint): boolean {
  const typed = Object.values(bp.inputs)
    .flatMap((def) => [def.default, def.example])
    .filter((v): v is string => typeof v === "string" && wordsOf(v).length >= 3)
    .map(wordsOf);
  return [bp.tier1_http!, ...(bp.tier1_http!.preFlight ?? [])].some((request) => {
    const url = new URL(withoutPlaceholders(request.urlTemplate, "0"));
    const segments = url.pathname.split(/[/;]/).map(decodePart);
    const values = [
      ...url.searchParams.values(),
      ...Object.values(request.queryParams ?? {}).map((v) => withoutPlaceholders(v, "0")),
    ].map(decodePart);
    const search = segments.findIndex((part) => SEARCH_SEGMENT_RE.test(part));
    return (
      segments.some(
        (part, i) =>
          /\s/.test(part) ||
          !ENDPOINT_SEGMENT_RE.test(/^search[-_](.+)$/i.exec(part)?.[1] ?? "search") ||
          (search >= 0 && i > search && part !== "" && !ENDPOINT_SEGMENT_RE.test(part)),
      ) ||
      values.some((v) => /\s/.test(v.trim()) || v.length > 40) ||
      typed.some((words) => [...segments, ...values].some((part) => wordsOf(part) === words))
    );
  });
}

export type PreparedShare = { ok: true; blueprint: Blueprint } | { ok: false; reason: string };

/**
 * Builds exactly what leaves this machine for the shared catalog: the site, the request pattern and
 * the reading rules. Everything else about the action (texts, browser steps, run counts) stays here.
 * An action whose request only works with values that must stay here is not shared at all, because
 * without them it would return something else under the same name.
 */
export function prepareShare(given: Blueprint): PreparedShare {
  const bp = withoutRest(given);
  const t1 = bp.tier1_http;
  if (!t1) return { ok: false, reason: "It only works through browser steps, which are not shared." };
  if (t1.answer) return { ok: false, reason: "It was saved from what was done on a page, and what the page says can be about one person." };
  if (
    bp.sessionRequired ||
    (t1.vaultBindings?.length ?? 0) > 0 ||
    [t1, ...(t1.preFlight ?? [])].some((r) => Object.keys(r.headers ?? {}).some(isLoginHeader))
  ) {
    return { ok: false, reason: "It needs a login, so it stays on this machine." };
  }
  if (t1.nextPage && !isUsualNextPage(t1.nextPage)) {
    return { ok: false, reason: "It looks for the next page in an unusual place, so it stays on this machine." };
  }
  const scrubbed = scrubBlueprintForPublicShare(bp);
  const request = (from: Blueprint) =>
    [from.tier1_http!, ...(from.tier1_http!.preFlight ?? [])].map((r) => [
      r.urlTemplate,
      Object.entries(r.queryParams ?? {}).sort(),
      r.bodyTemplate,
    ]);
  if (!isDeepStrictEqual(request(bp), request(scrubbed)) || holdsTypedText(bp)) {
    return {
      ok: false,
      reason: "Its address contains fixed values that stay on this machine, so it was not shared.",
    };
  }
  // A header filled with something the action neither asks for nor reads from the site comes from this person.
  const explained = new Set([
    ...Object.keys(bp.inputs),
    ...RUNTIME_PLACEHOLDERS,
    ...(t1.preFlight ?? []).flatMap((step) => step.extract.map((found) => found.asParam)),
  ]);
  const personalHeader = [t1, ...(t1.preFlight ?? [])].some((r) =>
    Object.values(r.headers ?? {}).some((value) =>
      [...value.matchAll(/\{\{\s*(?:json:)?([\w.-]+)\s*\}\}/g)].some((match) => !explained.has(match[1]!)),
    ),
  );
  if (personalHeader) {
    return { ok: false, reason: "It sends a value in a header that stays on this machine, so it was not shared." };
  }
  return {
    ok: true,
    blueprint: BlueprintSchema.parse({
      id: scrubbed.id,
      domain: scrubbed.domain,
      intent: scrubbed.intent,
      actionKind: scrubbed.actionKind,
      visibility: "public",
      version: scrubbed.version,
      updatedAt: scrubbed.updatedAt,
      source: scrubbed.source,
      inputs: Object.fromEntries(
        Object.entries(scrubbed.inputs).map(([name, { type, required, default: value }]) => [
          name,
          { type, required, ...(value !== undefined ? { default: value } : {}) },
        ]),
      ),
      tier1_http: scrubbed.tier1_http,
      outputContract: scrubbed.outputContract,
    }),
  };
}

/** One line for a person who just compiled an action. */
export function describeContribution(
  receipt: ContributionReceipt | undefined,
  bp: Pick<Blueprint, "domain" | "intent">,
): string | undefined {
  switch (receipt?.status) {
    case "published":
      return `Added to the shared catalog. Anyone can now run: webrail run ${bp.domain} ${bp.intent}`;
    case "repaired":
      return "Your version replaced a broken one in the shared catalog.";
    case "already_covered":
      return "The shared catalog already has a working version of this action.";
    case "pending_verification":
      return "Sent to the shared catalog. It is published once an automatic live check passes.";
    case "pending_review":
      return `Sent to the shared catalog. A maintainer reviews it first: ${receipt.reason ?? "it is not a plain public read."}`;
    case "not_shared":
      return receipt.reason;
    default:
      return undefined;
  }
}

export function isInSharedCatalog(receipt: ContributionReceipt | undefined): boolean {
  return receipt?.status === "published" || receipt?.status === "repaired";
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

  const share = async (
    bp: Blueprint,
    sampleItems: ExtractedItem[],
    about: { movedByAgent?: boolean } = {},
  ): Promise<ContributionReceipt> => {
    const prepared = prepareShare(bp);
    if (!prepared.ok) return { status: "not_shared", reason: prepared.reason };
    const safeSamples =
      sampleItems.length > 0 ? buildSanitizedProofSampleItems(prepared.blueprint) : [];
    const res = await fetch(`${base}/v1/actions/propose`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        ...authHeaders,
      },
      redirect: "manual",
      body: JSON.stringify({
        blueprint: prepared.blueprint,
        sampleItems: safeSamples,
        requestIntact: true,
        ...(about.movedByAgent ? { movedByAgent: true } : {}),
      }),
      signal: AbortSignal.timeout(8000),
    });
    return readContributionReceipt(res);
  };

  const listTeamActions = async (): Promise<RemoteActionSummary[]> => {
    const res = await fetch(`${base}/v1/actions?visibility=private`, {
      headers: { accept: "application/json", ...authHeaders },
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return [];
    const payload = (await res.json()) as { actions?: RemoteActionSummary[] };
    return Array.isArray(payload.actions) ? payload.actions : [];
  };

  /**
   * The registry hands a private action only to keys of the team that owns it. On a person's own machine
   * it is then simply theirs: it runs with their own sign-in, like one they saved themselves.
   */
  const asOwnTeams = <T extends { visibility?: string; orgId?: string }>(action: T): T =>
    action.visibility === "private" && apiKey && !orgId ? { ...action, orgId: undefined } : action;

  return guardSyncHooks({
    async pull(domain: string, intent: string, about?: { isBroken?: boolean }): Promise<Blueprint | null> {
      const url = `${base}/v1/actions/${encodeURIComponent(normalizeDomain(domain))}/${encodeURIComponent(intent)}`;
      let lastErr: unknown;
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const res = await fetch(url, {
            headers: {
              accept: "application/json",
              ...authHeaders,
              // Nothing about the run is sent, only that this action needs a look. Off where sharing is off.
              ...(about?.isBroken && !readOnly && !isShareDisabledEnv() ? { "x-webrail-broken": "1" } : {}),
            },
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
          return asOwnTeams(parsed);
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
      return Array.isArray(payload.actions) ? payload.actions.map(asOwnTeams) : [];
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
          share,
          async push(bp: Blueprint, sampleItems: ExtractedItem[], about?: { movedByAgent?: boolean }): Promise<boolean> {
            const receipt = await share(bp, sampleItems, about);
            return receipt.status === "published" || receipt.status === "repaired";
          },

          async pushPrivate(bp: Blueprint): Promise<boolean> {
            // Read in the person's own Chrome: only this computer can run it, and names on such a page can be anybody's.
            if (!apiKey || isMadeInOwnChrome(bp)) return false;
            const url = `${base}/v1/actions/private`;
            const scrubbedPrivate = scrubBlueprintCredentials({
              ...withoutRest(bp),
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
            const body = (await res.json().catch(() => ({}))) as {
              ok?: boolean;
              error?: unknown;
              reason?: unknown;
            };
            if (!res.ok) {
              const why = body.error ?? body.reason;
              // The caller tells the person what the server said instead of guessing.
              throw new Error(typeof why === "string" && why ? why.slice(0, 300) : `HTTP ${res.status}`);
            }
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
  }, apiKey ? listTeamActions : undefined);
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
  if (net.isIP(host)) return isPrivateOrReservedIp(host);
  return scopeFromName(host) === "internal";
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

  const urls = collectBlueprintUrlTemplates(bp);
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
  status?: ContributionReceipt["status"];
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

  // Asking to share is enough for a site we do not know, but not for one that only resolves inside.
  if (scopeFromName(bp.domain) === "public" && !(await isPublicAddress(bp.domain))) {
    return {
      ok: false,
      code: "PUBLIC_SHARE_BLOCKED_INTERNAL_HOST",
      reason: `${bp.domain} is not reachable as a public site, so it was not shared.`,
    };
  }

  const prepared = prepareShare(bp);
  if (!prepared.ok) return { ok: false, code: "PUBLIC_SHARE_REJECTED", reason: prepared.reason };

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
        blueprint: prepared.blueprint,
        sampleItems: gate.proofSamples,
        requestIntact: true,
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
    const receipt = await readContributionReceipt(res);
    const accepted = isInSharedCatalog(receipt);
    return {
      // Received and waiting for a check is a successful upload, just not public yet.
      ok: receipt.status !== "not_shared",
      accepted,
      status: receipt.status,
      ...(receipt.status === "not_shared" ? { code: "PUBLIC_SHARE_REJECTED" } : {}),
      ...(receipt.reason ? { reason: receipt.reason } : {}),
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
