import fs from "node:fs";
import path from "node:path";
import { getDefaultChromeProfileDir } from "./cdp-fallback.js";
import type { BrowserDoor } from "./browser-transport.js";

/**
 * Which way a site let this computer in after it had refused a plain request. The next run starts there instead
 * of being refused again. Only names of sites, and only here; after a day the short way is tried once more.
 */
const KEPT_MS = 24 * 60 * 60_000;
const MAX_SITES = 500;
type Doors = Record<string, { door: BrowserDoor; at: number; isLong?: true }>;

const file = () => path.join(path.dirname(getDefaultChromeProfileDir()), "doors.json");

function read(): Doors {
  try {
    const doors = JSON.parse(fs.readFileSync(file(), "utf8")) as Doors;
    return doors && typeof doors === "object" && !Array.isArray(doors) ? doors : {};
  } catch {
    return {};
  }
}

export function knownDoor(domain: string, now = Date.now()): BrowserDoor | undefined {
  const known = read()[domain];
  return known && now - known.at < KEPT_MS && ["hidden", "window", "own"].includes(known.door) ? known.door : undefined;
}

/** Whether the pages of a site draw their lists only when somebody goes down to them. */
export const isLongSite = (domain: string): boolean => read()[domain]?.isLong === true;

/** `null` when the plain way works again. */
export function rememberDoor(domain: string, door: BrowserDoor | null, now = Date.now(), isLong = isLongSite(domain)): void {
  const doors = read();
  if (!door && !(domain in doors)) return;
  if (door) doors[domain] = { door, at: now, ...(isLong ? { isLong: true as const } : {}) };
  else delete doors[domain];
  const kept = Object.entries(doors).filter(([, d]) => now - d.at < (d.isLong ? 30 * KEPT_MS : KEPT_MS)).sort((a, b) => b[1].at - a[1].at).slice(0, MAX_SITES);
  try {
    fs.mkdirSync(path.dirname(file()), { recursive: true, mode: 0o700 });
    const temp = `${file()}.${process.pid}.tmp`;
    fs.writeFileSync(temp, JSON.stringify(Object.fromEntries(kept)), { mode: 0o600 });
    fs.renameSync(temp, file());
  } catch {
    // Without it the next run only takes longer.
  }
}

/**
 * Sites that let in no browser of ours and answer a plain request. Such a visit helps nobody, and some of these sites
 * answer nothing at all for some minutes after it. So it is not made again; after a day it is tried once more.
 */
const plainFile = () => path.join(path.dirname(getDefaultChromeProfileDir()), "plain-only.json");

function readPlainOnly(): Record<string, number> {
  try {
    const sites = JSON.parse(fs.readFileSync(plainFile(), "utf8")) as Record<string, number>;
    return sites && typeof sites === "object" && !Array.isArray(sites) ? sites : {};
  } catch {
    return {};
  }
}

/** The site of an address, which can also be one with inputs in it. */
const hostIn = (address: string): string => {
  const whole = address.replace(/\{\{[^}]*\}\}/g, "x");
  return URL.canParse(whole) ? new URL(whole).host.toLowerCase().replace(/^www\./, "") : "";
};

export const letsNoBrowserIn = (address: string, now = Date.now()): boolean => {
  const at = readPlainOnly()[hostIn(address)];
  return typeof at === "number" && now - at < KEPT_MS;
};

export function noteNoBrowser(address: string, now = Date.now()): void {
  const kept = Object.entries({ ...readPlainOnly(), [hostIn(address)]: now }).filter(([, at]) => now - at < KEPT_MS).sort((a, b) => b[1] - a[1]).slice(0, MAX_SITES);
  try {
    fs.mkdirSync(path.dirname(plainFile()), { recursive: true, mode: 0o700 });
    const temp = `${plainFile()}.${process.pid}.tmp`;
    fs.writeFileSync(temp, JSON.stringify(Object.fromEntries(kept)), { mode: 0o600 });
    fs.renameSync(temp, plainFile());
  } catch {
    // Without it the site is visited in vain once more.
  }
}
