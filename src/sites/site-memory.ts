import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { printRecords, sizeRecords } from "../compiler/find-records.js";
import type { KnownRun } from "../compiler/repair.js";
import { getUserConfigPath } from "../config/user-config.js";
import type { ExtractedItem } from "../engine/extractor.js";
import { isSensitiveParamKey, isSensitiveSecretValue } from "../schema/blueprint.js";

/**
 * What each action returned last, so that it can be repaired when its page changes: the inputs it ran with
 * and fingerprints of up to ten records. One small private file per action on this machine, sealed with a
 * key of this machine, because a price or a name could be guessed from its fingerprint. The records
 * themselves are not in it, and it is never sent anywhere.
 */
interface Memory extends KnownRun {
  version: 1;
  id: string;
}

/** A page used many times a minute does not need to be remembered every time. */
const REMEMBER_AGAIN_AFTER_MS = 60_000;

function folder(): string {
  return path.join(path.dirname(getUserConfigPath()), "site-memory");
}

/** Made once per machine. Without it the memory cannot be read, and starts anew. */
function machineKey(): Buffer {
  const file = path.join(folder(), "key");
  try {
    const key = Buffer.from(fs.readFileSync(file, "utf-8").trim(), "base64");
    if (key.length === 32) return key;
  } catch {
    // not made yet
  }
  fs.mkdirSync(folder(), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, crypto.randomBytes(32).toString("base64"), { encoding: "utf-8", mode: 0o600 });
  try {
    // Another program may have made one in the meantime; the first one counts.
    fs.linkSync(tmp, file);
  } catch {
    // kept as it is
  } finally {
    fs.rmSync(tmp, { force: true });
  }
  return Buffer.from(fs.readFileSync(file, "utf-8").trim(), "base64");
}

/** Something that only this computer can read again, and only under the name it was kept by. */
export function seal(content: { id: string }): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", machineKey(), iv);
  cipher.setAAD(Buffer.from(content.id));
  const data = Buffer.concat([cipher.update(JSON.stringify(content), "utf-8"), cipher.final()]);
  return JSON.stringify({ version: 1, iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), data: data.toString("base64") });
}

export function open<T = Memory>(raw: string, id: string): T {
  const box = JSON.parse(raw) as { iv: string; tag: string; data: string };
  const decipher = crypto.createDecipheriv("aes-256-gcm", machineKey(), Buffer.from(box.iv, "base64"));
  decipher.setAAD(Buffer.from(id));
  decipher.setAuthTag(Buffer.from(box.tag, "base64"));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(box.data, "base64")), decipher.final()]).toString("utf-8")) as T;
}

function fileOf(id: string): string {
  return path.join(folder(), `${crypto.createHash("sha256").update(id).digest("hex").slice(0, 32)}.json`);
}

/** Tests that did not ask for their own folder must not read or write the developer's. */
function isOff(): boolean {
  return (process.env.VITEST === "true" && !process.env.WEBRAIL_CONFIG_PATH) || /^(?:1|true)$/.test(process.env.WEBRAIL_DISABLE_STATS ?? "");
}

export function recallRun(id: string): KnownRun | undefined {
  if (isOff()) return undefined;
  try {
    const memory = open(fs.readFileSync(fileOf(id), "utf-8"), id);
    return memory?.version === 1 && memory.id === id && Array.isArray(memory.records)
      ? { params: memory.params ?? {}, records: memory.records, ...(Array.isArray(memory.sizes) ? { sizes: memory.sizes } : {}), ...(typeof memory.total === "number" ? { total: memory.total } : {}), ...(memory.isCut === true ? { isCut: true } : {}), ...(memory.shapes && typeof memory.shapes === "object" ? { shapes: memory.shapes } : {}) }
      : undefined;
  } catch {
    return undefined;
  }
}

/** What the values of each field look like, with every letter as x and every digit as 0. Nobody can read from it what they were. */
function shapesOf(items: ExtractedItem[]): Record<string, string> {
  const shapes: Record<string, string> = {};
  for (const item of items) for (const [name, value] of Object.entries(item)) {
    if ((typeof value === "string" || typeof value === "number") && String(value).trim() !== "") shapes[name] ??= String(value).slice(0, 60).replace(/\p{L}/gu, "x").replace(/\p{N}/gu, "0");
  }
  return shapes;
}

/** Fields that used to have a value and are empty in every record now: the page changed a little. */
export function lostFields(known: KnownRun | undefined, items: ExtractedItem[]): string[] {
  if (!known || known.records.length < 2 || items.length < 2) return [];
  const now = printRecords(items);
  const names = new Set(known.records.flatMap((r) => Object.keys(r)));
  return [...names].filter((n) => known.records.filter((r) => r[n]).length >= known.records.length / 2 && !now.some((r) => r[n]));
}

/** How long the list was. A run that asks for less does not forget what an earlier one with the same inputs has found out. */
function lengthOf(items: ExtractedItem[], limit: number | undefined, params: KnownRun["params"], before: KnownRun | undefined): Pick<KnownRun, "total" | "isCut"> {
  if (limit !== undefined && items.length < limit) return { total: items.length };
  const inputsOf = (all: KnownRun["params"]): string => JSON.stringify(Object.entries(all).filter(([name]) => name !== "limit").sort(([a], [b]) => (a < b ? -1 : 1)));
  return before?.total !== undefined && before.total >= items.length && inputsOf(before.params) === inputsOf(params) ? { total: before.total } : { isCut: true };
}

/** Never fails the run it describes. */
export function rememberRun(id: string, params: Record<string, unknown>, items: ExtractedItem[], opts: { afterRepair?: boolean; /** How many entries were asked for. With fewer than that the list was a whole one. */ limit?: number } = {}): void {
  if (isOff() || items.length === 0) return;
  try {
    const target = fileOf(id);
    const age = Date.now() - (fs.statSync(target, { throwIfNoEntry: false })?.mtimeMs ?? 0);
    if (!opts.afterRepair && age >= 0 && age < REMEMBER_AGAIN_AFTER_MS) return;
    const plain: KnownRun["params"] = {};
    for (const [name, value] of Object.entries(params)) {
      if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") continue;
      if (isSensitiveParamKey(name) || isSensitiveSecretValue(String(value))) return;
      plain[name] = value;
    }
    // A page that lost a field is remembered as it was, or the field could not be found again.
    if (!opts.afterRepair && lostFields(recallRun(id), items).length > 0) return;
    const memory: Memory = { version: 1, id, params: plain, records: printRecords(items), sizes: sizeRecords(items), shapes: shapesOf(items), ...lengthOf(items, opts.limit, plain, recallRun(id)) };
    if (memory.records.length === 0) return;
    fs.mkdirSync(folder(), { recursive: true, mode: 0o700 });
    const tmp = `${target}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, seal(memory), { encoding: "utf-8", mode: 0o600 });
    fs.renameSync(tmp, target);
  } catch {
    // Without a memory a later repair is harder; the run itself is fine.
  }
}

export function forgetAllBut(ids: Set<string>): void {
  if (isOff()) return;
  try {
    const keep = new Set([...ids].map((id) => path.basename(fileOf(id))));
    for (const file of fs.readdirSync(folder())) {
      if (/^[a-f0-9]{32}\.json$/.test(file) && !keep.has(file)) fs.rmSync(path.join(folder(), file), { force: true });
    }
  } catch {
    // nothing remembered yet
  }
}
