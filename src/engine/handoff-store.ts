import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { assertSafePublicUrl } from "./net-guard.js";
import { getRegistrableDomain } from "./public-suffix.js";
import {
  isSensitiveParamKey,
  isSensitiveSecretValue,
  scrubUrlPathTokens,
} from "../schema/blueprint.js";

export const SAFE_HANDOFF_ID_RE = /^ho_[a-f0-9]{16}$/;
const DEFAULT_HANDOFF_TTL_MS = 30 * 60 * 1000; // 30 minutes
const PRUNE_AGE_MS = 24 * 60 * 60 * 1000; // 24 hours

/**
 * Strips embedded credentials (userinfo), OAuth/hash fragments, and sensitive query parameters
 * recursively (including nested absolute and relative callback URLs) before persisting or logging.
 */
export function sanitizeHandoffUrl(rawUrl: string, depth = 0): string {
  const u = new URL(rawUrl);
  u.username = "";
  u.password = "";
  u.hash = "";
  for (const [k, v] of Array.from(u.searchParams.entries())) {
    if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
      u.searchParams.delete(k);
    } else if (depth < 3 && /^https?:\/\//i.test(v)) {
      try {
        const cleanedNested = sanitizeHandoffUrl(v, depth + 1);
        if (cleanedNested !== v) {
          u.searchParams.set(k, cleanedNested);
        }
      } catch {
        // leave non-URL values alone
      }
    } else if (depth < 3 && v.startsWith("/") && (v.includes("?") || v.includes("#"))) {
      try {
        const cleanedRel = sanitizeHandoffUrl(`https://rel.invalid${v}`, depth + 1);
        const relUrl = new URL(cleanedRel);
        const nextRel = `${relUrl.pathname}${relUrl.search}`;
        if (nextRel !== v) {
          u.searchParams.set(k, nextRel);
        }
      } catch {
        // leave non-URL values alone
      }
    }
  }
  // Scrub token/secret-like path segments (e.g. /reset/<jwt-or-high-entropy-token>) as well as query params
  const pathScrubbed = scrubUrlPathTokens(u.toString(), undefined, true).urlTemplate.replace(
    /\{\{[a-zA-Z0-9_]+\}\}/g,
    "[REDACTED]",
  );
  return pathScrubbed;
}

/**
 * Redacts userinfo, fragments, path tokens, and sensitive/signed query values before printing
 * a handoff URL to terminal stdout/stderr or MCP logs.
 */
export function redactUrlForLog(rawUrl: string): string {
  try {
    const clean = sanitizeHandoffUrl(rawUrl);
    const pathScrubbed = scrubUrlPathTokens(clean, undefined, true).urlTemplate;
    const u = new URL(pathScrubbed);
    for (const [k, v] of Array.from(u.searchParams.entries())) {
      if (isSensitiveParamKey(k) || isSensitiveSecretValue(v) || v.length > 48) {
        u.searchParams.set(k, "[REDACTED]");
      }
    }
    return u.toString();
  } catch {
    return "[INVALID_URL]";
  }
}

export interface HumanHandoffRecord {
  id: string;
  url: string;
  reason: string;
  kind: "verification" | "login";
  createdAt: string;
  expiresAt: string;
  resolvedAt?: string;
  /** Optional portal domain bound to this handoff for exact session capture on resume. */
  sessionDomain?: string;
  /** Optional named session profile bound to this handoff (e.g. "work"). */
  sessionProfile?: string;
  /** When somebody was really told: a message arrived, or an agent was shown it. */
  toldAt?: string;
  /** They were told before, at this time, and have not come yet. Never kept in the file. */
  askedAt?: string;
}

/** For an agent, so that the person is called once for a site and not at every run. */
export const askedAlready = (at: string, command: string): string =>
  `This was reported at ${new Date(at).toISOString().slice(0, 16).replace("T", " ")} UTC and is not done yet. When the person has heard of it from you, do not ask again. When they have not, tell them once. Go on with what does not need this site. It is: ${command}`;

/** The call for the same site and the same reason that nobody has answered yet. Another reason is another call. */
function openCall(dir: string, asked: { url: string; kind: string; reason: string; sessionDomain?: string; sessionProfile?: string; heldAt?: string }): HumanHandoffRecord | null {
  const host = new URL(asked.url).host;
  let found: HumanHandoffRecord | null = null;
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith(".json") || !SAFE_HANDOFF_ID_RE.test(name.slice(0, -5))) continue;
    try {
      const old = JSON.parse(fs.readFileSync(path.join(dir, name), "utf-8")) as HumanHandoffRecord;
      const isSame = old.id === name.slice(0, -5) && !old.resolvedAt && old.kind === asked.kind && old.reason === asked.reason && new URL(old.url).host === host && old.sessionDomain === asked.sessionDomain && old.sessionProfile === asked.sessionProfile;
      if (isSame && Date.now() - Date.parse(old.createdAt) < PRUNE_AGE_MS && !(asked.heldAt && Date.parse(asked.heldAt) > Date.parse(old.createdAt)) && (!found || old.createdAt > found.createdAt)) found = old;
    } catch {
      // not one of ours
    }
  }
  return found;
}

export function getDefaultHandoffsDir(): string {
  const override = process.env.WEBRAIL_HANDOFFS_DIR?.trim();
  if (override) return path.resolve(override);
  return path.join(os.homedir(), ".webrail", "handoffs");
}

function ensureHandoffsDir(dir = getDefaultHandoffsDir()): string {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    // ignore on non-POSIX filesystems
  }
  return dir;
}

function pruneStaleHandoffs(dir: string): void {
  try {
    const now = Date.now();
    for (const file of fs.readdirSync(dir)) {
      if (!file.endsWith(".json")) continue;
      const id = file.slice(0, -5);
      if (!SAFE_HANDOFF_ID_RE.test(id)) continue;
      const fp = path.join(dir, file);
      try {
        const st = fs.statSync(fp);
        if (now - st.mtimeMs > PRUNE_AGE_MS) {
          fs.rmSync(fp, { force: true });
        }
      } catch {
        // ignore single file errors
      }
    }
  } catch {
    // ignore
  }
}

/**
 * Persists a strictly non-secret human handoff pointer (`~/.webrail/handoffs/<id>.json`, mode 0600)
 * when an automated session hits a CAPTCHA, human verification wall, or login wall.
 * Stores ZERO cookies, tokens, or credentials: only the safe target URL and reason so the user
 * can run `npx webrail resume [id]` in their local terminal to verify visually and continue.
 */
export async function createHumanHandoff(opts: {
  url: string;
  reason: string;
  kind: "verification" | "login";
  allowLocalhost?: boolean;
  ttlMs?: number;
  dir?: string;
  sessionDomain?: string;
  sessionProfile?: string;
  /** When the sign-in was last seen to hold. A call from before that was answered. */
  heldAt?: string;
}): Promise<HumanHandoffRecord> {
  const sanitizedUrl = sanitizeHandoffUrl(opts.url);
  await assertSafePublicUrl(sanitizedUrl, { allowLocalhost: opts.allowLocalhost ?? false });
  const dir = ensureHandoffsDir(opts.dir);
  pruneStaleHandoffs(dir);

  const cleanReason = opts.reason
    .replace(/https?:\/\/\S+/g, (u) => redactUrlForLog(u))
    .slice(0, 300);
  const before = openCall(dir, { ...opts, url: sanitizedUrl, reason: cleanReason });
  const id = before?.id ?? `ho_${crypto.randomBytes(8).toString("hex")}`;
  const now = Date.now();
  const ttl = Math.max(60_000, Math.min(opts.ttlMs ?? DEFAULT_HANDOFF_TTL_MS, 24 * 60 * 60_000));
  const record: HumanHandoffRecord = {
    id,
    url: sanitizedUrl,
    reason: cleanReason,
    kind: opts.kind,
    createdAt: before?.createdAt ?? new Date(now).toISOString(),
    expiresAt: new Date(now + ttl).toISOString(),
    ...(opts.sessionDomain ? { sessionDomain: opts.sessionDomain } : {}),
    ...(opts.sessionProfile ? { sessionProfile: opts.sessionProfile } : {}),
    ...(before?.toldAt ? { toldAt: before.toldAt } : {}),
  };

  const fp = path.join(dir, `${id}.json`);
  const tmp = `${fp}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(record, null, 2) + "\n", { encoding: "utf-8", mode: 0o600 });
  fs.renameSync(tmp, fp);
  return before?.toldAt ? { ...record, askedAt: before.toldAt } : record;
}

export async function loadHumanHandoff(
  id: string,
  opts: { allowLocalhost?: boolean; dir?: string } = {},
): Promise<HumanHandoffRecord | null> {
  const cleanId = id.trim();
  if (!SAFE_HANDOFF_ID_RE.test(cleanId)) {
    throw new Error(`INVALID_HANDOFF_ID: Invalid handoff id "${cleanId}"`);
  }
  const dir = opts.dir ? path.resolve(opts.dir) : getDefaultHandoffsDir();
  const fp = path.join(dir, `${cleanId}.json`);
  if (!fs.existsSync(fp)) return null;
  const raw = JSON.parse(fs.readFileSync(fp, "utf-8")) as HumanHandoffRecord;
  if (!raw || typeof raw.url !== "string" || !raw.expiresAt) return null;
  if (Date.parse(raw.expiresAt) <= Date.now()) {
    fs.rmSync(fp, { force: true });
    return null;
  }
  const cleanUrl = sanitizeHandoffUrl(raw.url);
  await assertSafePublicUrl(cleanUrl, { allowLocalhost: opts.allowLocalhost ?? false });
  return { ...raw, url: cleanUrl };
}

export async function loadLatestPendingHandoff(
  opts: { allowLocalhost?: boolean; dir?: string } = {},
): Promise<HumanHandoffRecord | null> {
  const dir = opts.dir ? path.resolve(opts.dir) : getDefaultHandoffsDir();
  if (!fs.existsSync(dir)) return null;
  const now = Date.now();
  const records: HumanHandoffRecord[] = [];
  for (const file of fs.readdirSync(dir)) {
    if (!file.endsWith(".json")) continue;
    const id = file.slice(0, -5);
    if (!SAFE_HANDOFF_ID_RE.test(id)) continue;
    try {
      const rec = JSON.parse(fs.readFileSync(path.join(dir, file), "utf-8")) as HumanHandoffRecord;
      if (rec && !rec.resolvedAt && Date.parse(rec.expiresAt) > now) {
        records.push(rec);
      }
    } catch {
      // ignore corrupt
    }
  }
  records.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  for (const rec of records) {
    try {
      const cleanUrl = sanitizeHandoffUrl(rec.url);
      await assertSafePublicUrl(cleanUrl, { allowLocalhost: opts.allowLocalhost ?? false });
      return { ...rec, url: cleanUrl };
    } catch {
      continue;
    }
  }
  return null;
}

/** Somebody was told now. Until then the next one who can tell the person does. */
export function noteTold(id: string, dir = getDefaultHandoffsDir()): void {
  const file = path.join(path.resolve(dir), `${id}.json`);
  if (!SAFE_HANDOFF_ID_RE.test(id) || !fs.existsSync(file)) return;
  try {
    const record = JSON.parse(fs.readFileSync(file, "utf-8")) as HumanHandoffRecord;
    if (record.toldAt) return;
    const temp = `${file}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(temp, JSON.stringify({ ...record, toldAt: new Date().toISOString() }, null, 2) + "\n", { encoding: "utf-8", mode: 0o600 });
    fs.renameSync(temp, file);
  } catch {
    // The next one tells them again.
  }
}

/** The person has signed in to this site, so whatever they were called for there is done. */
export function closeCallsFor(url: string, dir = getDefaultHandoffsDir()): void {
  if (!URL.canParse(url) || !fs.existsSync(dir)) return;
  const site = getRegistrableDomain(new URL(url).hostname) ?? new URL(url).hostname;
  for (const name of fs.readdirSync(dir)) {
    const id = name.slice(0, -5);
    if (!name.endsWith(".json") || !SAFE_HANDOFF_ID_RE.test(id)) continue;
    try {
      const old = JSON.parse(fs.readFileSync(path.join(dir, name), "utf-8")) as HumanHandoffRecord;
      const host = new URL(old.url).hostname;
      if (!old.resolvedAt && (getRegistrableDomain(host) ?? host) === site) markHumanHandoffResolved(id, dir);
    } catch {
      // not one of ours
    }
  }
}

export function markHumanHandoffResolved(id: string, dir = getDefaultHandoffsDir()): boolean {
  const cleanId = id.trim();
  if (!SAFE_HANDOFF_ID_RE.test(cleanId)) return false;
  const fp = path.join(path.resolve(dir), `${cleanId}.json`);
  if (!fs.existsSync(fp)) return false;
  try {
    const rec = JSON.parse(fs.readFileSync(fp, "utf-8")) as HumanHandoffRecord;
    rec.resolvedAt = new Date().toISOString();
    const tmp = `${fp}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(rec, null, 2) + "\n", { encoding: "utf-8", mode: 0o600 });
    fs.renameSync(tmp, fp);
    return true;
  } catch {
    return false;
  }
}
