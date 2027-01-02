import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getUserConfigPath, isOfflineEnv } from "../config/user-config.js";
import { parseLocalePriceNumber, type ExtractedItem, type ParamsMap } from "../engine/extractor.js";
import type { RunResult, WebRailRunner } from "../engine/runner.js";
import { isSensitiveParamKey, isSensitiveSecretValue } from "../schema/blueprint.js";
import { sendWebhook, type WebhookTransport } from "../server/webhook-message.js";
import { open, seal } from "./site-memory.js";

/**
 * Looks at a site again and again with a saved action and says what is different: a lower price, back in stock, a new
 * entry, another status. The first look only remembers. What was seen stays on this computer, sealed with its key.
 */

export const WATCH_KINDS = ["new", "gone", "price", "price-drop", "stock", "back-in-stock", "changed"] as const;
export type WatchKind = (typeof WATCH_KINDS)[number];

export interface WatchChange {
  kind: Exclude<WatchKind, "price-drop" | "back-in-stock">;
  title: string;
  url?: string;
  field?: string;
  from?: string | number | boolean;
  to?: string | number | boolean;
}

export interface WatchSettings {
  domain: string;
  intent: string;
  params?: ParamsMap;
  everyMinutes?: number;
  /** Empty: every difference. */
  on?: WatchKind[];
  /** Only prices at or under this. */
  below?: number;
  /** Uses the saved sign-in of the site. */
  session?: string;
  webhook?: string;
  /** A message on this computer. On by default when there is no webhook. */
  desktop?: boolean;
}

interface Seen {
  key: string;
  title: string;
  url?: string;
  price?: number;
  inStock?: boolean;
  other: Record<string, string>;
}

export interface Watch extends WatchSettings {
  id: string;
  version: 1;
  everyMinutes: number;
  createdAt: number;
  lastCheckAt?: number;
  lastChangeAt?: number;
  /** Checks in a row that got no answer. */
  failures: number;
  lastError?: string;
  seen?: Seen[];
  /** Every entry there ever was, so that one that comes back is not new. */
  known?: string[];
  actionVersion?: number;
}

export interface WatchCheck {
  id: string;
  domain: string;
  intent: string;
  ok: boolean;
  /** The first look: there was nothing to compare with yet. */
  first?: boolean;
  changes: WatchChange[];
  items: number;
  error?: string;
  told?: boolean;
}

export const MIN_EVERY_MINUTES = 5;
const DEFAULT_EVERY_MINUTES = 60;
const MAX_WATCHES = 200;
const MAX_ITEMS = 500;
const MAX_KNOWN = 5_000;
const TELL_AFTER_FAILURES = 3;
/** Differs on every look, or says how the entry is doing among the others. */
const RESTLESS_RE = /^(?:rank|position|index|score|points|votes|upvotes|likes|views|comments?|commentCount|comment_count|image|imageUrl|thumbnail|avatar|icon|fetchedAt|timestamp|age|timeAgo|summary_html)$/i;
const TIME_AGO_RE = /\b(?:\d+|an?|few)\s*(?:s|m|h|d|w|mo|y|sec(?:ond)?|min(?:ute)?|hour|day|week|month|year)s?\s+ago\b|^(?:just now|yesterday|today)\b|\uBC29\uAE08|\d+\s*(?:\uCD08|\uBD84|\uC2DC\uAC04|\uC77C|\uC8FC|\uAC1C\uC6D4|\uB144)\s*\uC804/i;
const TRACKING_RE = /^(?:utm_.+|gclid|fbclid|srsltid|ref|ref_|_pos|_sid|_ss|_psq|_v|variant_ref|position)$/i;

const folder = (): string => path.join(path.dirname(getUserConfigPath()), "watches");
const fileOf = (id: string): string => path.join(folder(), `${id}.json`);
const words = (value: unknown): string => String(value ?? "").replace(/\s+/g, " ").trim();

export function parseEvery(text: string): number {
  const m = /^\s*(\d+(?:\.\d+)?)\s*(m|min|minutes?|h|hours?|d|days?)?\s*$/i.exec(text);
  const minutes = m ? Number(m[1]) * (/^d/i.test(m[2] ?? "") ? 1440 : /^h/i.test(m[2] ?? "") ? 60 : 1) : NaN;
  if (!Number.isFinite(minutes) || minutes < MIN_EVERY_MINUTES || minutes > 31 * 1440) {
    throw new Error(`INVALID_PARAM: "${text}" is no usable interval. Use for example 30m, 1h or 1d, at least ${MIN_EVERY_MINUTES}m.`);
  }
  return Math.round(minutes);
}

export function addWatch(settings: WatchSettings): Watch {
  for (const [name, value] of Object.entries(settings.params ?? {})) {
    if (isSensitiveParamKey(name) || isSensitiveSecretValue(String(value))) throw new Error(`INVALID_PARAM: "${name}" looks like a password or key, and a watch keeps its inputs. Use --session or the vault instead.`);
  }
  const all = listWatches();
  const same = (w: Watch) => w.domain === settings.domain && w.intent === settings.intent && JSON.stringify(w.params ?? {}) === JSON.stringify(settings.params ?? {}) && w.session === settings.session;
  const before = all.find(same);
  if (!before && all.length >= MAX_WATCHES) throw new Error(`TOO_MANY_WATCHES: ${MAX_WATCHES} is the most. Remove one with \`webrail watch remove <id>\`.`);
  const watch: Watch = {
    // What was seen stays when only the settings are changed.
    ...(before ?? { failures: 0, createdAt: Date.now() }),
    ...settings,
    version: 1,
    id: before?.id ?? crypto.randomBytes(4).toString("hex"),
    everyMinutes: settings.everyMinutes ?? before?.everyMinutes ?? DEFAULT_EVERY_MINUTES,
  };
  save(watch);
  return watch;
}

export function listWatches(): Watch[] {
  let files: string[] = [];
  try {
    files = fs.readdirSync(folder());
  } catch {
    return [];
  }
  return files.filter((f) => /^[a-f0-9]{8}\.json$/.test(f)).flatMap((f) => {
    const watch = read(f.slice(0, 8));
    return watch ? [watch] : [];
  }).sort((a, b) => a.createdAt - b.createdAt);
}

function read(id: string): Watch | null {
  try {
    const watch = open<Watch>(fs.readFileSync(fileOf(id), "utf-8"), id);
    return watch?.version === 1 && watch.id === id && typeof watch.domain === "string" ? watch : null;
  } catch {
    return null;
  }
}

function save(watch: Watch): void {
  fs.mkdirSync(folder(), { recursive: true, mode: 0o700 });
  const tmp = `${fileOf(watch.id)}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, seal(watch), { encoding: "utf-8", mode: 0o600 });
  fs.renameSync(tmp, fileOf(watch.id));
}

export function removeWatch(id: string): boolean {
  if (!/^[a-f0-9]{8}$/.test(id) || !fs.existsSync(fileOf(id))) return false;
  fs.rmSync(fileOf(id), { force: true });
  return true;
}

function stockOf(item: ExtractedItem): boolean | undefined {
  for (const name of ["inStock", "in_stock", "available", "isAvailable", "availability", "stock", "stockStatus", "stock_status"]) {
    const value = item[name];
    if (typeof value === "boolean") return value;
    if (typeof value === "number") return value > 0;
    if (typeof value !== "string" || !value.trim()) continue;
    if (/out[\s_-]*of[\s_-]*stock|sold[\s_-]*out|unavailable|not available|discontinued|\uD488\uC808|\uC77C\uC2DC\uD488\uC808|^(?:false|no|0)$/i.test(value)) return false;
    if (/in[\s_-]*stock|available|\uC7AC\uACE0\s*\uC788|\uAD6C\uB9E4\s*\uAC00\uB2A5|^(?:true|yes)$/i.test(value)) return true;
  }
  return undefined;
}

function priceOf(item: ExtractedItem): number | undefined {
  for (const name of ["price", "salePrice", "sale_price", "currentPrice", "amount", "total"]) {
    const value = item[name];
    const price = typeof value === "number" ? value : typeof value === "string" ? parseLocalePriceNumber(value) : null;
    if (price !== null && Number.isFinite(price) && price >= 0) return price;
  }
  return undefined;
}

function addressOf(value: unknown): string | undefined {
  if (typeof value !== "string" || !URL.canParse(value)) return undefined;
  const url = new URL(value);
  url.hash = "";
  for (const name of [...url.searchParams.keys()]) if (TRACKING_RE.test(name)) url.searchParams.delete(name);
  return url.toString();
}

/** What is worth comparing about each entry, under a name that stays the same from look to look. */
export function readEntries(items: ExtractedItem[]): Seen[] {
  const taken = new Map<string, number>();
  return items.slice(0, MAX_ITEMS).map((item) => {
    const url = addressOf(item.url);
    const title = words(item.title ?? item.name ?? item.label ?? item.id ?? url).slice(0, 200);
    const id = [item.id, item.sku, item.variantId, item.handle].find((v) => (typeof v === "string" || typeof v === "number") && String(v));
    const name = id !== undefined ? `id:${id}` : url ? `url:${url}` : `title:${title.toLowerCase()}`;
    const count = (taken.get(name) ?? 0) + 1;
    taken.set(name, count);
    const price = priceOf(item);
    const inStock = stockOf(item);
    const other: Record<string, string> = {};
    for (const [field, value] of Object.entries(item)) {
      if (RESTLESS_RE.test(field) || /^(?:url|id|sku|handle|variantId)$/.test(field) || /price|amount|total|stock|availab/i.test(field)) continue;
      if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") continue;
      const said = words(value).slice(0, 300);
      if (said && !TIME_AGO_RE.test(said) && !/^https?:\/\//.test(said)) other[field] = said;
    }
    return { key: count > 1 ? `${name}#${count}` : name, title, other, ...(url ? { url } : {}), ...(price !== undefined ? { price } : {}), ...(inStock !== undefined ? { inStock } : {}) };
  });
}

/** What is different, before anybody's wishes are applied. */
export function compareEntries(before: Seen[], known: ReadonlySet<string>, now: Seen[]): WatchChange[] {
  const old = new Map(before.map((entry) => [entry.key, entry]));
  const changes: WatchChange[] = [];
  const at = (entry: Seen) => ({ title: entry.title, ...(entry.url ? { url: entry.url } : {}) });
  for (const entry of now) {
    const was = old.get(entry.key);
    if (!was) {
      if (!known.has(entry.key)) changes.push({ kind: "new", ...at(entry), ...(entry.price !== undefined ? { to: entry.price } : {}) });
      continue;
    }
    if (was.price !== undefined && entry.price !== undefined && was.price !== entry.price) changes.push({ kind: "price", ...at(entry), field: "price", from: was.price, to: entry.price });
    if (was.inStock !== undefined && entry.inStock !== undefined && was.inStock !== entry.inStock) changes.push({ kind: "stock", ...at(entry), field: "stock", from: was.inStock, to: entry.inStock });
    for (const [field, value] of Object.entries(entry.other)) {
      if (was.other[field] !== undefined && was.other[field] !== value) changes.push({ kind: "changed", ...at(entry), field, from: was.other[field]!, to: value });
    }
  }
  // An entry that slid off the end of a full list is not gone. Only a shorter list has lost something.
  if (now.length < before.length) {
    const here = new Set(now.map((entry) => entry.key));
    for (const entry of before) if (!here.has(entry.key)) changes.push({ kind: "gone", ...at(entry) });
  }
  return changes;
}

export function wanted(change: WatchChange, on: readonly WatchKind[] | undefined, below: number | undefined): boolean {
  if (below !== undefined) {
    const price = change.kind === "price" || change.kind === "new" ? change.to : undefined;
    if (typeof price !== "number" || price > below || (change.kind === "price" && typeof change.from === "number" && change.from <= below)) return false;
  }
  if (!on || on.length === 0) return true;
  return on.some((kind) =>
    kind === "price-drop" ? change.kind === "price" && Number(change.to) < Number(change.from) : kind === "back-in-stock" ? change.kind === "stock" && change.to === true : kind === change.kind,
  );
}

export function describeChange(change: WatchChange): string {
  const { kind, title, field, from, to } = change;
  if (kind === "new") return `New: ${title}${typeof to === "number" ? ` (${to})` : ""}`;
  if (kind === "gone") return `No longer listed: ${title}`;
  if (kind === "price") return `${Number(to) < Number(from) ? "Lower price" : "Higher price"}: ${title}, ${from} -> ${to}`;
  if (kind === "stock") return `${to ? "Back in stock" : "Out of stock"}: ${title}`;
  return `${title}: ${field} is now "${String(to).slice(0, 80)}" (was "${String(from).slice(0, 80)}")`;
}

export type Tell = (watch: Watch, title: string, changes: WatchChange[], lines: string[]) => Promise<boolean>;

/** The page's words are passed as arguments, never as part of a command or a script. */
function showOnDesktop(title: string, text: string): Promise<boolean> {
  const [file, args] =
    process.platform === "darwin"
      ? ["/usr/bin/osascript", ["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run", "--", title, text]]
      : process.platform === "linux"
        ? ["notify-send", ["--app-name=webrail", "--", title, text]]
        : ["", []];
  if (!file) return Promise.resolve(false);
  return new Promise((resolve) => execFile(file as string, args as string[], { timeout: 10_000 }, (err) => resolve(!err)));
}

export function teller(transport?: WebhookTransport): Tell {
  return async (watch, title, changes, lines) => {
    const some = lines.length > 8 ? [...lines.slice(0, 8), `and ${lines.length - 8} more`] : lines;
    const sent = watch.webhook
      ? await sendWebhook(watch.webhook, { title, lines: some, json: { event: "watch.changed", watch: watch.id, domain: watch.domain, action: watch.intent, title, changes: changes.slice(0, 100) } }, transport)
      : false;
    const shown = (watch.desktop ?? !watch.webhook) ? await showOnDesktop(title, some.slice(0, 3).join("\n")) : false;
    return sent || shown;
  };
}

/** One look. Never throws, and never takes a site that does not answer for one that is empty. */
export async function checkWatch(watch: Watch, runner: Pick<WebRailRunner, "run">, tell: Tell | null, now = Date.now()): Promise<WatchCheck> {
  const about = { id: watch.id, domain: watch.domain, intent: watch.intent };
  let result: RunResult;
  try {
    result = await runner.run(watch.domain, watch.intent, watch.params ?? {}, { noCache: true, limit: 100, limitIsDisplayOnly: true, onlyReads: true, repairsItself: true, ...(watch.session ? { useSession: true, sessionProfile: watch.session } : {}) });
  } catch (err) {
    result = { ok: false, items: [], actionKind: "read", error: err instanceof Error ? err.message : String(err) } as unknown as RunResult;
  }
  // Another program may have changed or removed it while the site was answering.
  const latest = read(watch.id);
  if (!latest) return { ...about, ok: false, changes: [], items: 0, error: "This watch was removed." };
  latest.lastCheckAt = now;
  const entries = result.ok ? readEntries(result.items) : [];
  const isSuddenlyEmpty = result.ok && entries.length === 0 && (latest.seen?.length ?? 0) > 0;
  if (!result.ok || isSuddenlyEmpty) {
    latest.failures++;
    latest.lastError = result.ok ? "The site answered with an empty list." : words(result.error ?? result.errorCode ?? "The site did not answer.").slice(0, 300);
    if (latest.failures === TELL_AFTER_FAILURES && tell) await tell(latest, `${latest.domain} cannot be checked`, [], [latest.lastError]).catch(() => false);
    save(latest);
    return { ...about, ok: false, changes: [], items: 0, error: latest.lastError };
  }
  const isFirst = !latest.seen;
  // After a repair an entry can bear another name or other fields. Then everything would look new.
  const before = new Set((latest.seen ?? []).map((entry) => entry.key));
  const isOtherAction = latest.actionVersion !== undefined && latest.actionVersion !== result.version && entries.filter((e) => before.has(e.key)).length < Math.min(before.size, entries.length) / 2;
  const all = isFirst || isOtherAction ? [] : compareEntries(latest.seen!, new Set(latest.known), entries);
  const changes = all.filter((change) => wanted(change, latest.on, latest.below));
  let told = false;
  if (changes.length > 0) {
    latest.lastChangeAt = now;
    const lines = changes.map(describeChange);
    if (tell) told = await tell(latest, changes.length === 1 ? `${latest.domain}: ${lines[0]!.slice(0, 120)}` : `${latest.domain}: ${changes.length} changes`, changes, lines).catch(() => false);
  }
  latest.failures = 0;
  delete latest.lastError;
  latest.seen = entries;
  latest.known = [...new Set([...entries.map((entry) => entry.key), ...(latest.known ?? [])])].slice(0, MAX_KNOWN);
  latest.actionVersion = result.version;
  save(latest);
  return { ...about, ok: true, ...(isFirst || isOtherAction ? { first: true } : {}), changes, items: entries.length, ...(changes.length > 0 ? { told } : {}) };
}

/** A site that does not answer is asked less and less often, up to once a day. */
const waitOf = (watch: Watch): number => Math.min(watch.everyMinutes * 2 ** Math.min(watch.failures, 6), Math.max(watch.everyMinutes, 1_440)) * 60_000;
export const isDue = (watch: Watch, now = Date.now()): boolean => !watch.lastCheckAt || now - watch.lastCheckAt >= waitOf(watch) * 0.97;

/** Takes a watch for this program, so that several running at once do not all ask the site. */
function claim(id: string): boolean {
  const lock = path.join(folder(), `${id}.lock`);
  try {
    fs.writeFileSync(lock, String(process.pid), { flag: "wx", mode: 0o600 });
    return true;
  } catch {
    try {
      if (Date.now() - fs.statSync(lock).mtimeMs > 10 * 60_000) fs.rmSync(lock, { force: true });
    } catch {
      // Just let go.
    }
    return false;
  }
}

export async function checkDueWatches(runner: Pick<WebRailRunner, "run">, tell: Tell | null, opts: { ids?: string[]; everything?: boolean; onCheck?: (check: WatchCheck) => void } = {}): Promise<WatchCheck[]> {
  if (isOfflineEnv()) return [];
  const checks: WatchCheck[] = [];
  const chosen = listWatches().filter((w) => (opts.ids ? opts.ids.includes(w.id) : opts.everything || isDue(w)));
  const bySite = new Map<string, Watch[]>();
  for (const watch of chosen) bySite.set(watch.domain, [...(bySite.get(watch.domain) ?? []), watch]);
  // Sites side by side, but one site only ever one question at a time.
  const sites = [...bySite.values()];
  const work = async () => {
    for (let own = sites.shift(); own; own = sites.shift()) {
      for (const watch of own) {
        if (!claim(watch.id)) continue;
        try {
          const latest = read(watch.id);
          if (!latest || (!opts.ids && !opts.everything && !isDue(latest))) continue;
          const check = await checkWatch(latest, runner, tell);
          checks.push(check);
          opts.onCheck?.(check);
        } catch {
          // One watch must not stop the others.
        } finally {
          fs.rmSync(path.join(folder(), `${watch.id}.lock`), { force: true });
        }
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(4, sites.length) }, work));
  return checks;
}

/** Checks what is due for as long as this program runs. */
export function keepWatching(opts: { runner: () => Promise<Pick<WebRailRunner, "run">>; onCheck?: (check: WatchCheck) => void; pollMs?: number; unref?: boolean; tell?: Tell }): { stop: () => void } {
  let isRunning = true;
  let timer: NodeJS.Timeout | undefined;
  const again = (ms: number) => {
    timer = setTimeout(async () => {
      try {
        if (listWatches().some((w) => isDue(w))) await checkDueWatches(await opts.runner(), opts.tell ?? teller(), { ...(opts.onCheck ? { onCheck: opts.onCheck } : {}) });
      } catch {
        // The next look comes anyway.
      }
      if (isRunning) again(opts.pollMs ?? 60_000);
    }, ms);
    if (opts.unref !== false) timer.unref();
  };
  again(Math.min(5_000, opts.pollMs ?? 5_000));
  return {
    stop() {
      isRunning = false;
      if (timer) clearTimeout(timer);
    },
  };
}
