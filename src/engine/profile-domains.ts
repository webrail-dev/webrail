import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { WEBRAIL } from "../config/own-command.js";
import { assertNotSymlink } from "../policy/policy-engine.js";
import { chromeProfileDirFor, listChromeProfileDirs, setChromeProfileOwner } from "./cdp-fallback.js";
import { getRegistrableDomain, isSameSiteHost } from "./public-suffix.js";

/**
 * Sites the person signed in to through `webrail login`. The saved browser profile carries their
 * cookies, so an agent may use it only for these sites and never for an arbitrary URL.
 */
function profileDomainsPath(profile?: string): string {
  const profileDir = chromeProfileDirFor(profile);
  return path.join(path.dirname(profileDir), `${path.basename(profileDir)}-domains.json`);
}

function hostOf(hostOrUrl: string): string | null {
  const raw = hostOrUrl.trim();
  if (!raw) return null;
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    return url.hostname.toLowerCase() || null;
  } catch {
    return null;
  }
}

/** Recorded sites. A missing, unreadable, or malformed file means none. */
export function listProfileDomains(profile?: string): string[] {
  const file = profileDomainsPath(profile);
  try {
    assertNotSymlink(file);
    const parsed = JSON.parse(fs.readFileSync(file, "utf-8")) as { domains?: unknown };
    if (!Array.isArray(parsed?.domains)) return [];
    return parsed.domains.filter((d): d is string => typeof d === "string" && hostOf(d) === d);
  } catch {
    return [];
  }
}

export function isProfileDomain(hostOrUrl: string, profile?: string): boolean {
  const host = hostOf(hostOrUrl);
  return host !== null && listProfileDomains(profile).some((domain) => isSameSiteHost(domain, host));
}

export function recordProfileDomain(url: string, profile?: string): void {
  const host = hostOf(url);
  if (!host) return;
  setChromeProfileOwner(profile);
  if (isProfileDomain(host, profile)) return;
  writeProfileDomains([...listProfileDomains(profile), getRegistrableDomain(host) ?? host].sort(), profile);
}

function writeProfileDomains(domains: string[], profile?: string): void {
  const file = profileDomainsPath(profile);
  assertNotSymlink(file);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify({ version: 1, domains }, null, 2) + "\n", {
      encoding: "utf-8",
      mode: 0o600,
      flag: "wx",
    });
    fs.renameSync(tmp, file);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

/** Stops the saved browser profile from being used for one site. */
export function forgetProfileDomain(hostOrUrl: string, profile?: string): void {
  const host = hostOf(hostOrUrl);
  const kept = listProfileDomains(profile).filter((d) => !host || !isSameSiteHost(d, host));
  if (kept.length < listProfileDomains(profile).length) writeProfileDomains(kept, profile);
}

/** Forgets every recorded site. Called before the saved profiles themselves are removed. */
export function clearProfileDomains(): void {
  fs.rmSync(profileDomainsPath(), { force: true });
  for (const dir of listChromeProfileDirs()) fs.rmSync(`${dir}-domains.json`, { force: true });
}

/** Error returned when a caller asks for the saved profile on a site it was not signed in for. */
export function profileDomainRefusal(url: string): {
  errorCode: string;
  error: string;
  hint: string;
} {
  let origin = url;
  try {
    origin = new URL(url).origin;
  } catch {
    // keep the value the caller passed
  }
  return {
    errorCode: "PROFILE_DOMAIN_NOT_ALLOWED",
    error: `The saved login profile is used only for sites you signed in to, and ${origin} is not one of them.`,
    hint: `Run \`${WEBRAIL} login ${origin}\` once in your terminal, then retry.`,
  };
}
