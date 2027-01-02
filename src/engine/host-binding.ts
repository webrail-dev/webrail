import type { Blueprint } from "../schema/blueprint.js";
import { isLocalhostAllowedByEnv } from "./net-guard.js";
import { isIpOrLocalHostname, isSameSiteHost } from "./public-suffix.js";

/**
 * Single source of truth for "may a blueprint for domain D talk to host H?".
 * Used at pull time, when a project overlay is loaded, and again on every rendered URL whenever
 * credentials (vault secrets, saved session cookies) are in play.
 */

/** Official API hosts that serve a domain's own data from a different registrable domain. */
const DOMAIN_SCOPED_API_HOSTS: Record<string, readonly string[]> = {
  "github.com": ["api.github.com"],
  "npmjs.com": ["api.npmjs.org", "registry.npmjs.org"],
  "news.ycombinator.com": ["hn.algolia.com", "hacker-news.firebaseio.com"],
  "reddit.com": ["www.reddit.com", "old.reddit.com"],
  "stackoverflow.com": ["api.stackexchange.com"],
  "askubuntu.com": ["api.stackexchange.com"],
  "serverfault.com": ["api.stackexchange.com"],
  "superuser.com": ["api.stackexchange.com"],
  "imdb.com": ["v3.sg.media-imdb.com"],
  "apps.apple.com": ["itunes.apple.com"],
  "open.fda.gov": ["api.fda.gov"],
  "store.steampowered.com": ["api.steampowered.com"],
};

/** Applicant-tracking hosts that serve public job boards for many company domains. */
const ATS_JOB_API_HOSTS = new Set([
  "boards-api.greenhouse.io",
  "api.ashbyhq.com",
  "jobs.ashbyhq.com",
  "api.lever.co",
]);

const JOB_INTENT_RE = /(?:^|_)jobs?(?:$|_)/i;

function bareHost(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
}

/** Accepts a bare domain or a URL-ish string and returns its lowercase hostname without `www.`. */
function domainToHost(domain: string): string {
  const trimmed = domain.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    try {
      return bareHost(new URL(trimmed).hostname);
    } catch {
      return "";
    }
  }
  return bareHost(trimmed.split(/[/?#]/, 1)[0]!.replace(/:\d+$/, ""));
}

export interface HostBindingOptions {
  /** Enables the job-board exception, which applies only to job-listing intents. */
  intent?: string;
  /** Treat 127.0.0.1 and localhost as interchangeable (local development and tests only). */
  allowLocalhost?: boolean;
  /**
   * Strict mode for requests that carry credentials: shared third-party API hosts
   * (job boards, algolia, ...) are not acceptable destinations.
   */
  credentialed?: boolean;
}

export function isHostBoundToDomain(
  urlHost: string,
  blueprintDomain: string,
  opts: HostBindingOptions = {},
): boolean {
  const lowerHost = urlHost.trim().toLowerCase().replace(/\.$/, "");
  const host = bareHost(urlHost);
  const domain = domainToHost(blueprintDomain);
  if (!host || !domain) return false;
  if (host === domain || (!isIpOrLocalHostname(domain) && host.endsWith(`.${domain}`))) return true;
  if (isSameSiteHost(host, domain)) return true;
  if (
    opts.allowLocalhost === true &&
    (host === "127.0.0.1" || host === "localhost") &&
    (domain === "127.0.0.1" || domain === "localhost")
  ) {
    return true;
  }
  if (Object.hasOwn(DOMAIN_SCOPED_API_HOSTS, domain) && DOMAIN_SCOPED_API_HOSTS[domain]!.includes(lowerHost)) {
    // github.com -> api.github.com style pairs are already same-site; the rest are third-party
    // hosts that must never receive this domain's cookies or secrets.
    return opts.credentialed !== true;
  }
  if (opts.credentialed === true) return false;
  if (domain.endsWith(".stackexchange.com") && lowerHost === "api.stackexchange.com") return true;
  return Boolean(opts.intent && JOB_INTENT_RE.test(opts.intent) && ATS_JOB_API_HOSTS.has(lowerHost));
}

/** Replaces `{{param}}` slots so a URL template can be parsed; slots in the host never match a domain. */
export function hostFromUrlTemplate(urlTemplate: string): string | null {
  try {
    return new URL(urlTemplate.replace(/\{\{[^}]*\}\}/g, "placeholder")).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/** Every URL a blueprint can request or hand to the user, as written (with `{{param}}` slots). */
export function collectBlueprintUrlTemplates(bp: Blueprint): string[] {
  const http = bp.tier1_http;
  return [
    http?.urlTemplate,
    ...(http?.preFlight ?? []).map((step) => step.urlTemplate),
    http?.postActionVerify?.urlTemplate,
    http?.checkoutHandoffUrlTemplate,
    ...(bp.tier2_dom?.steps ?? []).map((step) =>
      step.action === "goto" ? step.urlTemplate : undefined,
    ),
  ].filter((url): url is string => Boolean(url));
}

/** Every host that an action asks and that does not belong to its own domain. */
export function otherHostsOf(bp: Blueprint, opts: Omit<HostBindingOptions, "intent"> = {}): string[] {
  return collectBlueprintUrlTemplates(bp).flatMap((template) => {
    const host = hostFromUrlTemplate(template);
    return host && isHostBoundToDomain(host, bp.domain, { ...opts, intent: bp.intent }) ? [] : [host ?? template.slice(0, 80)];
  });
}

/** Host of the first blueprint URL that leaves the blueprint's own domain, or `null` if none does. */
export const findUnboundBlueprintHost = (bp: Blueprint, opts: Omit<HostBindingOptions, "intent"> = {}): string | null => otherHostsOf(bp, opts)[0] ?? null;

/** Whether an action asks for this page itself, whatever is filled into its address and whatever stands behind the "?". */
export function asksForPage(bp: Blueprint, page: string): boolean {
  const place = (address: string) => address.replace(/^https?:\/\/(?:www\.)?/i, "").replace(/[?#].*$/, "").replace(/\/+$/, "");
  const literal = (part: string) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return collectBlueprintUrlTemplates(bp).some((template) => new RegExp(`^${place(template).split(/\{\{.*?\}\}/).map(literal).join("[^/]+")}$`, "i").test(place(page)));
}

/** Whether this is the front page of the site and the action a search on it: that is how such a search is learned. */
export function searchesFrom(bp: Blueprint, page: string): boolean {
  if (!URL.canParse(page) || new URL(page).pathname !== "/") return false;
  const host = new URL(page).host.replace(/^www\./, "");
  return collectBlueprintUrlTemplates(bp).some((template) => template.includes("{{") && template.replace(/^https?:\/\/(?:www\.)?/i, "").split(/[/?#]/)[0] === host);
}

/**
 * Checkout links are opened by a person who is about to pay, so only an HTTPS page on the
 * blueprint's own site is ever returned.
 */
export function isSafeCheckoutHandoffUrl(url: string, bp: Blueprint): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.username || parsed.password) return false;
    const allowLocalhost = isLocalhostAllowedByEnv();
    if (parsed.protocol !== "https:" && !(allowLocalhost && isIpOrLocalHostname(parsed.hostname))) {
      return false;
    }
    return isHostBoundToDomain(parsed.hostname, bp.domain, { credentialed: true, allowLocalhost });
  } catch {
    return false;
  }
}
