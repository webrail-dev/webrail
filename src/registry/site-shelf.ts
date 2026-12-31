import { createHash } from "node:crypto";
import { getRegistrableDomain, isPublicSuffix, isSharedHostingSuffix } from "../engine/public-suffix.js";
import { normalizeDomain } from "./store.js";

/** The site that an address belongs to. Where unrelated people have an address each, that address. */
export function siteOf(raw: string): string | null {
  const host = normalizeDomain(raw).replace(/^www\./, "");
  // `nhs.uk` and `gov.uk` are endings under which others have their names, and sites as well.
  const site = getRegistrableDomain(host) ?? (isPublicSuffix(host) ? host : null);
  if (!site || !site.includes(".")) return null;
  return isSharedHostingSuffix(site.split(".").slice(1).join(".")) ? host : site;
}

/**
 * One of 256 shelves. Whoever wants to know what others found on a site asks for the whole shelf and takes what is theirs
 * from it, so the server learns neither the name of the site nor whether it had something for them.
 */
export const shelfOf = (site: string): string => createHash("sha256").update(site).digest("hex").slice(0, 2);
