import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getUserConfigPath } from "../config/user-config.js";
import { matchPolicyDomain, type WebRailPolicy } from "../policy/policy-engine.js";
import { isProfileDomain } from "./profile-domains.js";
import { getRegistrableDomain } from "./public-suffix.js";

/**
 * What was asked about a site and answered, so that it is asked once for the site and not for each action or each run.
 * Only marks and names of buttons, only on this computer, and nothing that a page said.
 */
export interface KnownBox {
  is: string;
  press?: string;
  anyNumber?: boolean;
}
interface SiteAnswers {
  at: number;
  /** Somebody has said once what tells that a change worked here. */
  isAnswered?: true;
  /** Boxes that lay over a page before anything was pressed, and what was done with them. */
  boxes?: KnownBox[];
}
const MAX_SITES = 500;
const MAX_BOXES = 20;

const file = () => path.join(path.dirname(getUserConfigPath()), "asked-once.json");

function read(): Record<string, SiteAnswers> {
  try {
    const sites = JSON.parse(fs.readFileSync(file(), "utf8")) as Record<string, SiteAnswers>;
    return sites && typeof sites === "object" && !Array.isArray(sites) ? sites : {};
  } catch {
    return {};
  }
}

function change(site: string, how: (old: SiteAnswers) => SiteAnswers): void {
  const sites = read();
  sites[site] = { ...how(sites[site] ?? { at: 0 }), at: Date.now() };
  const kept = Object.fromEntries(Object.entries(sites).sort((a, b) => b[1].at - a[1].at).slice(0, MAX_SITES));
  try {
    fs.mkdirSync(path.dirname(file()), { recursive: true, mode: 0o700 });
    const temp = `${file()}.${process.pid}.${crypto.randomBytes(3).toString("hex")}.tmp`;
    fs.writeFileSync(temp, JSON.stringify(kept), { mode: 0o600 });
    fs.renameSync(temp, file());
  } catch {
    // Without it the same is asked once more.
  }
}

const isBox = (box: unknown): box is KnownBox => Boolean(box) && typeof (box as KnownBox).is === "string" && ["string", "undefined"].includes(typeof (box as KnownBox).press);

export const boxesOf = (site: string): KnownBox[] => (Array.isArray(read()[site]?.boxes) ? read()[site]!.boxes!.filter(isBox) : []);
export const noteBox = (site: string, box: KnownBox): void => change(site, (old) => ({ ...old, boxes: [...(old.boxes ?? []).filter((b) => b.is !== box.is), box].slice(-MAX_BOXES) }));

export const noteAnswered = (site: string): void => change(site, (old) => ({ ...old, isAnswered: true }));

/**
 * The person has allowed this site: they signed in to it through `webrail login`, or the policy of the project names it for
 * changes. A policy that allows everything names nothing.
 */
export function isAllowedByPerson(site: string, opts: { profile?: string; policy?: WebRailPolicy } = {}): boolean {
  if (isProfileDomain(site, opts.profile)) return true;
  // "*.com" names nobody.
  const isNamed = (pattern: string) => getRegistrableDomain(pattern.replace(/^\*\.?/, "")) !== null && matchPolicyDomain(site, pattern);
  return (opts.policy?.allowWriteDomains ?? []).some(isNamed) || Object.entries(opts.policy?.domains ?? {}).some(([pattern, rule]) => rule.allowWrite === true && isNamed(pattern));
}

/** Whether what a page says after a change is told instead of asked about. */
export const isToldNotAsked = (site: string, opts: { profile?: string; policy?: WebRailPolicy } = {}): boolean => read()[site]?.isAnswered === true && isAllowedByPerson(site, opts);
