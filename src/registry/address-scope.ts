import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { collectBlueprintUrlTemplates, hostFromUrlTemplate } from "../engine/host-binding.js";
import { executeHttp } from "../engine/http-client.js";
import { isLocalhostAllowedByEnv, isPrivateOrReservedIp } from "../engine/net-guard.js";
import { checkRobotsAllowed } from "../engine/public-fetch.js";
import { isPublicSuffix, getRegistrableDomain, isSharedHostingSuffix } from "../engine/public-suffix.js";
import { isOfflineMode } from "../engine/safety-policy.js";
import { createPolicyUrlChecker, loadActivePolicy } from "../policy/policy-engine.js";
import type { RemoteActionSummary, RemoteSyncHooks } from "../engine/runner.js";
import type { Blueprint } from "../schema/blueprint.js";
import { isPrivateOrInternalReplayTarget } from "../share/report-card.js";
import { KNOWN_PUBLIC_HOSTS } from "./known-public-hosts.js";
import { normalizeDomain } from "./store.js";

/**
 * Decides, on the user's machine, whether the registry may learn that an address exists.
 *
 * Small public sites are looked up and reported as before. A company's internal address is never sent:
 * not in a lookup, not in a report of a missing action, not in an upload.
 */
export type NameScope = "known" | "public" | "internal" | "undecided";

const RESERVED_SUFFIX_RE =
  /(?:^|\.)(?:localhost|local|internal|intranet|corp|lan|home|private|test|example|invalid|arpa|onion)$/;

/** Labels people give to systems meant for staff, e.g. `vpn`, `hr-portal`, `jira`. */
const STAFF_LABEL_RE =
  /(?:^|[.-])(?:intranet|internal|intra|vpn|corp|erp|sso|adfs|jira|confluence|staging|stage|dev|test|qa|uat|admin|hr|payroll|backoffice|jenkins|grafana|gitlab|citrix|remote|extranet)(?:[.-]|$)/;

function listFromEnv(name: string): string[] {
  return (process.env[name] ?? "")
    .split(/[\s,]+/)
    .map((d) => d.trim().toLowerCase().replace(/^\*\./, ""))
    .filter(Boolean);
}

function matches(host: string, domains: string[]): boolean {
  return domains.some((d) => host === d || host.endsWith(`.${d}`));
}

function hostOf(domain: string): { host: string; hasPort: boolean } {
  const clean = normalizeDomain(domain);
  const bracketed = /^\[([^\]]+)\](:\d+)?$/.exec(clean);
  if (bracketed) return { host: bracketed[1]!, hasPort: Boolean(bracketed[2]) };
  if (net.isIP(clean)) return { host: clean, hasPort: false };
  const [host = "", port] = clean.split(":");
  return { host: host.replace(/\.+$/, ""), hasPort: port !== undefined };
}

function isLoopback(host: string): boolean {
  return host === "localhost" || host === "::1" || /^127\./.test(host);
}

/** What the name alone says. Used where nothing may be fetched, and by the server for older clients. */
export function scopeFromName(domain: string): NameScope {
  const { host, hasPort } = hostOf(domain);
  if (matches(host, listFromEnv("WEBRAIL_PRIVATE_DOMAINS"))) return "internal";
  if (!hasPort && KNOWN_PUBLIC_HOSTS.has(host)) return "known";
  if (hasPort || net.isIP(host) || !host.includes(".") || RESERVED_SUFFIX_RE.test(host)) return "internal";

  const site = getRegistrableDomain(host);
  // `gov.uk` and `nhs.uk` are endings and sites as well. What stands on the public list of endings is no name of a company's network.
  if (!site) return isPublicSuffix(host) ? "public" : "internal";
  if (host === site) {
    const [label = "", ...parent] = host.split(".");
    if (/(?:^|-)(?:intranet|internal)$/.test(label)) return "internal";
    return isSharedHostingSuffix(parent.join(".")) ? "undecided" : "public";
  }
  return STAFF_LABEL_RE.test(host.slice(0, -(site.length + 1))) ? "internal" : "undecided";
}

async function readPage(url: string): Promise<string> {
  try {
    const policy = loadActivePolicy();
    const policyCheck = policy ? createPolicyUrlChecker(policy) : undefined;
    policyCheck?.(url, "read");
    if (!(await checkRobotsAllowed(url, { timeoutMs: 3000 })).allowed) return "";
    const res = await executeHttp({
      method: "GET",
      url,
      timeoutMs: 4000,
      impersonate: "none",
      enforcePublicHost: true,
      actionKind: "read",
      ...(policyCheck ? { policyCheck } : {}),
    });
    return res.status === 200 ? res.body.toLowerCase() : "";
  } catch {
    return "";
  }
}

const MOST_PAGES_ABOUT = 3;
/** The site's own public pages point at this host, so its address is no secret. */
async function isAdvertised(host: string): Promise<boolean> {
  const named = new RegExp(`//${host.replace(/[.]/g, "\\.")}(?![a-z0-9.-])`);
  const site = getRegistrableDomain(host);
  if (site && site !== host) {
    const home = (await readPage(`https://${site}/`)) || (await readPage(`https://www.${site}/`));
    if (named.test(home)) return true;
    // The same page as on the public front of the site: `api.example.com` shows what `example.com` shows.
    if (home.length > 0 && home === (await readPage(`https://${host}/`))) return true;
    // Many sites name their other addresses on the page about them: `api.example.com` stands on `/api`.
    const labels = host.slice(0, -(site.length + 1)).split(/[.-]/);
    const about = [...home.matchAll(/\bhref\s*=\s*["']([^"'#]+)/g)].flatMap(([, link]) => {
      const url = URL.canParse(link!, `https://${site}/`) ? new URL(link!, `https://${site}/`) : null;
      const isIts = url !== null && getRegistrableDomain(url.hostname) === site;
      return isIts && `${url.hostname.slice(0, -site.length)}${url.pathname}`.split(/[^a-z0-9]+/).some((word) => labels.includes(word)) ? [url.href] : [];
    });
    for (const page of [...new Set(about)].slice(0, MOST_PAGES_ABOUT)) if (named.test(await readPage(page))) return true;
  }
  const sitemap = await readPage(`https://${host}/sitemap.xml`);
  return /<(?:urlset|sitemapindex)/.test(sitemap) && named.test(sitemap);
}

async function resolvesPublicly(host: string): Promise<boolean> {
  try {
    const found = await dns.lookup(host, { all: true });
    return found.length > 0 && found.every((a) => !isPrivateOrReservedIp(a.address));
  } catch {
    return false;
  }
}

/**
 * Whether the address may be the name of one person or customer, such as `jane-doe.blog.example.com`. Where everybody
 * gets an address of their own, one that nobody can have asked for opens as well.
 */
async function mayBeOnePersons(host: string): Promise<boolean> {
  const site = getRegistrableDomain(host);
  const labels = host.split(".");
  if (!site) return false;
  // On a hosting platform the first label is the customer's, although the whole counts as a site of its own.
  const own = labels.length - site.split(".").length + (isSharedHostingSuffix(site.split(".").slice(1).join(".")) ? 1 : 0);
  for (let i = 0; i < own; i++) {
    const behind = labels.slice(i + 1).join(".");
    // Under www stands the site itself.
    if (labels[i] === "www") continue;
    if (await dns.lookup(`${crypto.randomBytes(8).toString("hex")}.${behind}`).then(() => true, () => false)) return true;
  }
  return false;
}

const decisions = new Map<string, Promise<boolean>>();

/** True when the registry may be told about this address. */
export function isPublicAddress(domain: string): Promise<boolean> {
  const { host } = hostOf(domain);
  // Local test sites, only where local addresses are explicitly allowed (development and tests).
  if (isLoopback(host) && isLocalhostAllowedByEnv()) return Promise.resolve(true);
  const scope = scopeFromName(domain);
  if (scope === "known") return Promise.resolve(true);
  if (scope === "internal" || isOfflineMode()) return Promise.resolve(false);

  let decision = decisions.get(host);
  if (!decision) {
    decision = resolvesPublicly(host).then(async (ok) => ok && (scope === "public" || (!(await mayBeOnePersons(host)) && (await isAdvertised(host)))));
    decisions.set(host, decision);
  }
  return decision;
}

/**
 * Whether a private action may be kept in the user's own team space. A signed-in site on a normal address
 * may, as before; an internal address only when the company lists it in `WEBRAIL_TEAM_DOMAINS`.
 */
async function mayKeepInTeamSpace(domain: string): Promise<boolean> {
  const { host } = hostOf(domain);
  if (isLoopback(host) && isLocalhostAllowedByEnv()) return true;
  if (matches(host, listFromEnv("WEBRAIL_PRIVATE_DOMAINS"))) return false;
  if (matches(host, listFromEnv("WEBRAIL_TEAM_DOMAINS"))) return true;
  const scope = scopeFromName(domain);
  return scope === "known" || (scope !== "internal" && (await resolvesPublicly(host)));
}

/**
 * Whether a site may be named in the audit log the user's own organisation keeps: a public address, or an
 * internal one the company listed in `WEBRAIL_TEAM_DOMAINS`.
 */
export async function isNameableInTeamLog(domain: string): Promise<boolean> {
  const { host } = hostOf(domain);
  if (matches(host, listFromEnv("WEBRAIL_PRIVATE_DOMAINS"))) return false;
  return matches(host, listFromEnv("WEBRAIL_TEAM_DOMAINS")) || isPublicAddress(domain);
}

/**
 * Whether webrail's own AI may read a page there. It thinks on the server of webrail, so a page of a private network, and of
 * a site that was named in `WEBRAIL_PRIVATE_DOMAINS`, stays here until it is listed in `WEBRAIL_TEAM_DOMAINS`.
 */
export function mayOurAiRead(at: string): boolean {
  let host = at;
  try { host = new URL(/^[a-z][\w+.-]*:\/\//i.test(at) ? at : `https://${at}`).hostname.replace(/^\[|\]$/g, ""); } catch { return false; }
  if (matches(host, listFromEnv("WEBRAIL_PRIVATE_DOMAINS"))) return false;
  if (matches(host, listFromEnv("WEBRAIL_TEAM_DOMAINS"))) return true;
  return isLoopback(host) ? isLocalhostAllowedByEnv() : !isPrivateOrInternalReplayTarget(host);
}
/** The same by where its name leads: one that leads into a private network is an internal site, whatever it is called. */
export async function leadsInside(at: string): Promise<boolean> {
  if (!mayOurAiRead(at)) return true;
  const host = new URL(/^[a-z][\w+.-]*:\/\//i.test(at) ? at : `https://${at}`).hostname;
  if (isLoopback(host) || net.isIP(host) || matches(host, listFromEnv("WEBRAIL_TEAM_DOMAINS"))) return false;
  const found = await Promise.race([dns.lookup(host, { all: true }).catch(() => []), new Promise<[]>((r) => setTimeout(() => r([]), 2000).unref())]);
  // Some programs for a private connection give every name an address of this range, also those of public sites.
  return found.some((a) => isPrivateOrReservedIp(a.address) && !/^198\.1[89]\./.test(a.address));
}

/** A lookup must not hold up a run for long while an unfamiliar address is being checked. */
const LOOKUP_WAIT_MS = 2000;

function within(decision: Promise<boolean>, ms: number): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), ms);
  });
  return Promise.race([decision, late]).finally(() => clearTimeout(timer));
}

const WITHHELD: Record<string, () => unknown> = {
  pull: () => null,
  list: () => [],
  near: () => [],
  push: () => false,
  pushPrivate: () => false,
  reportMiss: () => undefined,
  share: () => ({ status: "not_shared", reason: "This looks like an internal address, so it stays on this machine." }),
};

/** The addresses a call would reveal: its domain and, for a whole action, every host its requests name. */
function addressArguments(first: unknown): string[] {
  if (typeof first === "string") return [first];
  const { domain, tier1_http, tier2_dom } = (first ?? {}) as Partial<Blueprint>;
  if (typeof domain !== "string" || !domain) return [];
  if (!tier1_http && !tier2_dom) return [domain];
  const hosts = collectBlueprintUrlTemplates(first as Blueprint).map(
    // A host that cannot be read is treated as one that must not leave.
    (template) => hostFromUrlTemplate(template) ?? "unreadable.invalid",
  );
  return [...new Set([domain, ...hosts])];
}

/** Every address and staff-only name written anywhere else in an action: link prefixes, query values, selectors. */
function embeddedHosts(first: unknown): string[] {
  const { tier1_http, tier2_dom, inputs, outputContract } = (first ?? {}) as Partial<Blueprint>;
  if (!tier1_http && !tier2_dom) return [];
  const read = (value: unknown): string => {
    let text = JSON.stringify(value) ?? "";
    for (let pass = 0; pass < 3 && /%[0-9a-f]{2}/i.test(text); pass++) {
      text = text.replace(/(?:%[0-9a-f]{2})+/gi, (part) => {
        try {
          return decodeURIComponent(part);
        } catch {
          return part;
        }
      });
    }
    return text;
  };
  const linked = [
    ...read([tier1_http, tier2_dom, inputs, outputContract]).matchAll(
      /https?:\/\/(\[[0-9a-f:.]+\](?::\d+)?|[a-z0-9.-]+(?::\d+)?)|\/\/(\[[0-9a-f:.]+\]|[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?)/gi,
    ),
  ].map((match) => (match[1] ?? match[2])!);
  // Names without "https://" count only where a request holds them, and only when they are clearly internal.
  const requests = [tier1_http, ...(tier1_http?.preFlight ?? [])].map((r) => [
    r?.urlTemplate,
    r?.queryParams,
    r?.headers,
    r?.bodyTemplate,
  ]);
  const named = [...read(requests).matchAll(/[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi)]
    .map((match) => match[0])
    .filter((name) =>
      net.isIP(name)
        ? isPrivateOrReservedIp(name)
        : RESERVED_SUFFIX_RE.test(name) ||
          (getRegistrableDomain(name) !== null && scopeFromName(name) === "internal"),
    );
  return [...new Set([...linked, ...named])];
}

/** Lighter than `isPublicAddress`: these are links to other places, so they need not be advertised. */
async function isOpenAddress(address: string): Promise<boolean> {
  const { host } = hostOf(address);
  if (isLoopback(host) && isLocalhostAllowedByEnv()) return true;
  const scope = scopeFromName(address);
  return scope === "known" || (scope !== "internal" && !isOfflineMode() && (await resolvesPublicly(host)));
}

/**
 * Wraps every call that names an address. New hooks are covered without a change here: any call whose
 * first argument is, or has, a domain is checked before it runs.
 */
export function guardSyncHooks(
  hooks: RemoteSyncHooks,
  listTeamActions?: () => Promise<RemoteActionSummary[]>,
): RemoteSyncHooks {
  let team: Promise<Set<string>> | undefined;
  /** Addresses the team stored itself, fetched as one list so that no single address is revealed. */
  const teamDomains = () =>
    (team ??= (listTeamActions?.() ?? Promise.resolve([]))
      .then((actions) => new Set(actions.map((a) => normalizeDomain(a.domain))))
      .catch(() => new Set<string>()));

  const guarded = Object.entries(hooks).map(([name, hook]) => [
    name,
    async (...args: unknown[]) => {
      const call = hook as (...a: unknown[]) => Promise<unknown>;
      const addresses = addressArguments(args[0]);
      const isLookup = name === "pull" || name === "list" || name === "near";
      const mayReveal = async (address: string): Promise<boolean> =>
        name === "pushPrivate"
          ? mayKeepInTeamSpace(address)
          : isLookup
            ? (await within(isPublicAddress(address), LOOKUP_WAIT_MS)) ||
              (await teamDomains()).has(normalizeDomain(address))
            : isPublicAddress(address);
      const mayMention = name === "pushPrivate" ? mayKeepInTeamSpace : isOpenAddress;
      const allowed = (
        await Promise.all([
          ...addresses.map(mayReveal),
          ...embeddedHosts(args[0])
            .filter((host) => !addresses.includes(host))
            .map(mayMention),
        ])
      ).every(Boolean);
      return allowed ? call(...args) : (WITHHELD[name]?.() ?? null);
    },
  ]);
  return Object.fromEntries(guarded) as RemoteSyncHooks;
}
