import { isWebrailItself } from "../config/own-command.js";
import { plainText } from "../engine/plain-text.js";
import { WEBRAIL } from "../config/own-command.js";
import { withoutRest } from "../engine/rest-of-page.js";
import net from "node:net";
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
import { isMadeInOwnChrome } from "../engine/own-chrome.js";
import { RUNTIME_PLACEHOLDERS } from "../engine/request-shape.js";
import { isOfflineMode } from "../engine/safety-policy.js";
import { holdUntilTold, sharingFor } from "../config/sharing.js";
import { isShareDisabledEnv } from "../config/user-config.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import { answersTo, routeOf, type Route } from "../box/as-route.js";
import { isOpenToAll } from "../box/stranger.js";
import { heardAnswers } from "./heard-answers.js";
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

/** The only thing that is sent for everybody. */
export async function sendRoute(base: string, route: Route, headers: Record<string, string>, doFetch: typeof fetch = fetch): Promise<ContributionReceipt> {
  const res = await doFetch(`${base}/v1/routes`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json", ...headers }, redirect: "manual", body: JSON.stringify({ address: route.address }), signal: AbortSignal.timeout(8000) });
  return res.ok ? { status: "noted" } : { status: "not_shared", reason: `Registry returned HTTP ${res.status}.` };
}

/**
 * Offers a freshly compiled public action to the shared catalog and says what happened to it.
 * Never throws: sharing must not affect the compile result.
 */
export async function contributePublicAction(
  saved: Blueprint,
  sync: RemoteSyncHooks | undefined,
  opts: { verifiedDirect: boolean; optedOut: boolean },
): Promise<ContributionReceipt | undefined> {
  if (saved.visibility !== "public" || !opts.verifiedDirect) return undefined;
  if (opts.optedOut) return { status: "not_shared", reason: "Sharing is turned off." };
  if (!sync?.share) {
    if (holdUntilTold(saved)) return { status: "not_shared", reason: "Saved on this computer. It is offered to the shared catalog after this answer." };
    return sync ? { status: "not_shared", reason: "Saved on this computer only." } : undefined;
  }
  return sync.share(saved).catch(
    (err: unknown): ContributionReceipt => ({
      status: "not_shared",
      reason: `Could not reach the registry: ${err instanceof Error ? err.message : String(err)}`,
    }),
  );
}

const wordsOf = (value: string): string => value.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{M}\p{N}]+/gu, " ").trim();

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

/** What was given, as words. One Latin letter, or a small number, stands in every address and says nothing. */
const givenWords = (values: unknown[]): string[] =>
  values
    .flatMap((v) => (typeof v === "string" || typeof v === "number" ? [wordsOf(decodePart(String(v)))] : []))
    .filter((words) => words !== "" && !/^(?:[a-z]|\d{1,3})$/.test(words));
/** Many languages write on without a space, or put an ending behind a word. Then it is looked for inside of others too. */
const goesOn = (words: string): boolean => /[^\p{Script=Latin}\p{N}\p{M} ]/u.test(words);
const holdsWords = (text: string, words: string): boolean => (goesOn(words) ? wordsOf(decodePart(text)).replace(/ /g, "").includes(words.replace(/ /g, "")) : ` ${wordsOf(decodePart(text))} `.includes(` ${words} `));

/** How many words of what was given stand in the name of an action, such as two in `find_rare_illness`. */
export function givenWordsInName(name: string, params: Record<string, unknown> = {}): number {
  return Math.max(0, ...givenWords(Object.values(params)).filter((words) => holdsWords(name, words)).map((words) => words.split(" ").length));
}

export type PreparedShare = { ok: true; route: Route } | { ok: false; reason: string };

/**
 * Exactly what leaves this machine for everybody: an address of a public site with blanks for all that somebody has put
 * there. The action itself, its names, its reading rules and every value stay here. webrail writes its own from the address.
 */
export function prepareShare(given: Blueprint): PreparedShare {
  const bp = withoutRest(given);
  const t1 = bp.tier1_http;
  if (!t1) return { ok: false, reason: "It only works through browser steps, which are not shared." };
  if (t1.answer) return { ok: false, reason: "It was saved from what was done on a page, and what the page says can be about one person." };
  const requests = [t1, ...(t1.preFlight ?? [])];
  if (bp.visibility !== "public" || bp.sessionRequired || (t1.vaultBindings?.length ?? 0) > 0 || requests.some((r) => Object.keys(r.headers ?? {}).some(isLoginHeader))) {
    return { ok: false, reason: "It needs a login, so it stays on this machine." };
  }
  // A header filled with something the action neither asks for nor reads from the site comes from this person.
  const explained = new Set([...Object.keys(bp.inputs), ...RUNTIME_PLACEHOLDERS, ...(t1.preFlight ?? []).flatMap((step) => step.extract.map((found) => found.asParam))]);
  if (requests.some((r) => Object.values(r.headers ?? {}).some((value) => [...value.matchAll(/\{\{\s*(?:json:)?([\w.-]+)\s*\}\}/g)].some((match) => !explained.has(match[1]!))))) {
    return { ok: false, reason: "It sends a value in a header that stays on this machine, so it was not shared." };
  }
  const route = routeOf(bp, heardAnswers());
  return route ? { ok: true, route } : { ok: false, reason: "Its address may say what was looked for, so it stays on this machine." };
}

/** Said when a stranger who brings nothing is not given the same. */
const NOT_OPEN = "Without anything of yours the site does not give the same answer, so it stays on this machine.";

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
    case "noted":
      return "Its address was shared, without your values.";
    case "not_shared":
      return receipt.reason;
    default:
      return undefined;
  }
}

/** Something of it has left this computer. */
export function wasShared(receipt: ContributionReceipt | undefined): boolean {
  return receipt !== undefined && receipt.status !== "not_shared";
}

/** The connection of this computer, with what may leave it and nothing more. */
export function syncHooksFor(
  conn: { registryUrl: string; apiKey?: string; autoProvisioned?: boolean },
  orgId?: string,
): RemoteSyncHooks {
  const { everybody, team } = sharingFor(conn);
  // Asked again each time, for a program whose connection is open already.
  return createRemoteSyncHooks(conn.registryUrl, conn.apiKey, orgId, { everybody, team, isOff: isShareDisabledEnv });
}

/** What the server says to somebody who gets nothing from it for now. Without it an empty answer looks as if there were nothing. */
let serverSaid: string | null = null;
/** What it says about a list of which only a part came. */
let listSaid: string | null = null;
let willSay = false;
export const whatServerSaid = (): string | null => serverSaid ?? listSaid;
/** A command says it when it ends, whatever it was. An agent hears it in the answer. */
function sayAtTheEnd(): void {
  if (isWebrailItself() && !willSay) process.once("exit", () => {
    if (whatServerSaid()) console.error(`webrail: ${whatServerSaid()}`);
  });
  willSay = true;
}
async function heard(res: Response): Promise<Response> {
  if (res.ok) serverSaid = null;
  else if (res.status === 403 || res.status === 429) {
    const { code, error } = ((await res.clone().json().catch(() => null)) ?? {}) as { code?: unknown; error?: unknown };
    if ((code !== "STOPPED" && code !== "ENOUGH_TODAY") || typeof error !== "string") return res;
    serverSaid = plainText(error).slice(0, 300);
    sayAtTheEnd();
  }
  return res;
}

export function createRemoteSyncHooks(
  registryUrl: string,
  apiKey?: string,
  orgId?: string,
  /** What may leave this computer: public actions with the names of missing ones, and private actions. Both by default. */
  opts?: { readOnly?: boolean; everybody?: boolean; team?: boolean; isOff?: () => boolean },
): RemoteSyncHooks {
  const base = registryUrl.replace(/\/$/, "");
  const readOnly = opts?.readOnly === true;
  const forEverybody = !readOnly && opts?.everybody !== false;
  const forTeam = !readOnly && opts?.team !== false;
  const authHeaders: Record<string, string> = {
    ...(apiKey ? { "x-webrail-key": apiKey } : {}),
    ...(orgId ? { "x-webrail-org": orgId } : {}),
  };
  /** Asks the server not to count what was looked for here and is missing. */
  const dontCount = { "x-webrail-no-share": "1" };
  const lookupHeaders = { ...authHeaders, ...(forEverybody ? {} : dontCount) };

  const share = async (bp: Blueprint): Promise<ContributionReceipt> => {
    if (opts?.isOff?.()) return { status: "not_shared", reason: "Sharing is turned off." };
    const prepared = prepareShare(bp);
    if (!prepared.ok) return { status: "not_shared", reason: prepared.reason };
    if (!(await isOpenToAll(answersTo(bp, heardAnswers())))) return { status: "not_shared", reason: NOT_OPEN };
    return sendRoute(base, prepared.route, authHeaders);
  };

  const listTeamActions = async (): Promise<RemoteActionSummary[]> => {
    const res = await fetch(`${base}/v1/actions?visibility=private`, {
      headers: { accept: "application/json", ...lookupHeaders },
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

  let unreached: string | null = null;
  const namesOf = async (domain: string): Promise<string[]> => {
    unreached = "it did not answer";
    const res = await fetch(`${base}/v1/actions?${new URLSearchParams({ domain: normalizeDomain(domain), limit: "200" })}`, {
      headers: { accept: "application/json", ...lookupHeaders },
      redirect: "manual",
      signal: AbortSignal.timeout(8000),
    }).catch(() => null);
    if (res) await heard(res);
    if (res) unreached = res.ok ? null : `HTTP ${res.status}`;
    const payload = res?.ok ? ((await res.json().catch(() => ({}))) as { actions?: RemoteActionSummary[] }) : {};
    return Array.isArray(payload.actions) ? payload.actions.map((action) => action.intent) : [];
  };

  return guardSyncHooks({
    async pull(domain: string, intent: string, about?: { isBroken?: boolean; isUncounted?: boolean }): Promise<Blueprint | null> {
      // A name can say what somebody looks for. So it is asked for only when it stands in the catalog's own list for the site.
      if (!forTeam && !(await namesOf(domain)).includes(intent)) return null;
      const url = `${base}/v1/actions/${encodeURIComponent(normalizeDomain(domain))}/${encodeURIComponent(intent)}`;
      let lastErr: unknown;
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const res = await fetch(url, {
            headers: {
              accept: "application/json",
              ...lookupHeaders,
              ...(about?.isUncounted ? dontCount : {}),
              // Nothing about the run is sent, only that this action needs a look. Off where sharing is off.
              ...(about?.isBroken && forEverybody && !isShareDisabledEnv() ? { "x-webrail-broken": "1" } : {}),
            },
            redirect: "manual",
            signal: AbortSignal.timeout(12_000),
          });
          await heard(res);
          if (res.status === 404) return null;
          if (res.status >= 500 && attempt === 0) {
            lastErr = new Error(`Registry HTTP ${res.status}`);
            continue;
          }
          if (!res.ok) {
            throw new Error(serverSaid ?? `Registry returned HTTP ${res.status}`);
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
      const res = await heard(await fetch(url, {
        headers: { accept: "application/json", ...lookupHeaders },
        redirect: "manual",
        signal: AbortSignal.timeout(8000),
      }));
      if (!res.ok) return [];
      const payload = (await res.json()) as { actions?: RemoteActionSummary[]; note?: unknown };
      listSaid = typeof payload.note === "string" ? plainText(payload.note).slice(0, 300) : null;
      if (listSaid) sayAtTheEnd();
      return Array.isArray(payload.actions) ? payload.actions.map(asOwnTeams) : [];
    },

    async near(site: string): Promise<string[]> {
      const res = await fetch(`${base}/v1/actions/near?${new URLSearchParams({ site: normalizeDomain(site) })}`, { headers: { accept: "application/json", ...lookupHeaders }, redirect: "manual", signal: AbortSignal.timeout(8000) });
      const { sites } = res.ok ? ((await res.json()) as { sites?: unknown }) : {};
      return Array.isArray(sites) ? sites.filter((one): one is string => typeof one === "string") : [];
    },

    async notReached(): Promise<string | null> {
      return unreached;
    },

    async summary(): Promise<RemoteCatalogSummary | null> {
      const url = `${base}/v1/actions?summary=1`;
      const res = await fetch(url, {
        headers: { accept: "application/json", ...lookupHeaders },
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

    ...(forEverybody
      ? {
          share,
          push: async (bp: Blueprint): Promise<boolean> => (await share(bp)).status === "noted",
        }
      : {}),

    ...(forTeam
      ? {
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
        }
      : {}),

    ...(forEverybody
      ? {
          async reportMiss(
            domain: string,
            _intent: string,
            reason = "blueprint_not_found",
          ): Promise<void> {
            // That something is missing for this site is worth knowing. Its name can say what somebody looks for, and is not told.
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
                intent: "any",
                reason,
              }),
              signal: AbortSignal.timeout(3000),
            }).catch(() => {});
          },
        }
      : {}),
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
 * Sharing that somebody asks for by name (`webrail promote <id> --share-public`). It goes through the same safety gates,
 * is off with `--offline` and `WEBRAIL_DISABLE_SHARE=1`, and sends what everything else sends: the address with blanks.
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
  if (!(await isOpenToAll(answersTo(bp, heardAnswers())))) return { ok: false, code: "PUBLIC_SHARE_REJECTED", reason: NOT_OPEN };

  const registryUrl = (opts?.registryUrl ?? process.env.WEBRAIL_REGISTRY_URL ?? "").trim();
  if (!registryUrl) {
    return {
      ok: false,
      code: "REGISTRY_NOT_CONFIGURED",
      reason: `No registry URL configured. Run \`${WEBRAIL} init\` to connect before sharing publicly.`,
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

  try {
    const receipt = await sendRoute(base, prepared.route, headers, opts?.fetchImpl);
    const sent = receipt.status === "noted";
    return { ok: sent, accepted: false, status: receipt.status, ...(sent ? {} : { code: "PUBLIC_SHARE_HTTP_ERROR", reason: receipt.reason }), scrubbedBlueprint: gate.scrubbedBlueprint, proofSamples: gate.proofSamples };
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
