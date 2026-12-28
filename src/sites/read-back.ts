import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { takeFileTurn } from "../config/turns.js";
import { getUserConfigPath } from "../config/user-config.js";
import type { Blueprint } from "../schema/blueprint.js";
import { numbersIn } from "./address-parts.js";

/**
 * How a change is known to be done: whoever did it the first time names a saved reading action that shows it. That action is
 * run before and after each change, and what was entered has to stand there afterwards. Nothing that a page says about
 * itself has to be understood for it, and nobody has to be asked.
 *
 * It is kept beside the actions and not in them, in a file of its own on this computer. So it goes nowhere with an action
 * that is shared or synchronised, and nobody else can say for this computer what counts as done.
 */
export interface SeenBy {
  intent: string;
  /** What the reading is asked with: something that is entered, a part of the address of the page, or always the same. */
  params: Record<string, { input: string } | { parts: string[] } | { is: string }>;
  /** Which fact has to say what was entered where. */
  facts: Record<string, string>;
  /** What is entered and does not stand there, so nobody sees whether it was taken. */
  notShown: string[];
}
type Item = Record<string, unknown>;
type Read = (intent: string, params: Record<string, string>, timeoutMs?: number) => Promise<{ ok: boolean; items?: Item[]; error?: string }>;

const plain = (value: unknown): string => String(value ?? "").replace(/\s+/g, " ").trim();
const nameOf = (name: string): string => name.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
const isNamedAlike = (a: string, b: string): boolean => nameOf(a) === nameOf(b);

/* What is kept. */

const file = () => path.join(path.dirname(getUserConfigPath()), "read-back.json");
/** An action that was taught anew does something else, and what showed the old one says nothing about it. */
const whatItDoes = (bp: Blueprint): string => {
  const begin = bp.tier2_dom?.steps.find((step) => step.action === "goto");
  return crypto.createHash("sha256").update(JSON.stringify([begin && "urlTemplate" in begin ? begin.urlTemplate : (bp.tier1_http?.urlTemplate ?? ""), Object.keys(bp.inputs).sort()])).digest("hex").slice(0, 24);
};
const keyOf = (registryDir: string, id: string) => crypto.createHash("sha256").update(`${path.resolve(registryDir)}\0${id}`).digest("hex").slice(0, 32);
const readAll = (): Record<string, { at: number; does: string; seenBy: SeenBy }> => {
  try {
    const all = JSON.parse(fs.readFileSync(file(), "utf8")) as ReturnType<typeof readAll>;
    return all && typeof all === "object" && !Array.isArray(all) ? all : {};
  } catch {
    return {};
  }
};

export function seenByOf(registryDir: string, bp: Blueprint): SeenBy | null {
  const kept = readAll()[keyOf(registryDir, bp.id)];
  return kept && kept.does === whatItDoes(bp) && kept.seenBy?.intent && Object.keys(kept.seenBy.facts ?? {}).length > 0 ? kept.seenBy : null;
}

/** Keeps it, or takes it away with null. */
export function keepSeenBy(registryDir: string, bp: Blueprint, seenBy: SeenBy | null): void {
  const { [keyOf(registryDir, bp.id)]: before, ...others } = readAll();
  if (!before && !seenBy) return;
  const all = { ...others, ...(seenBy ? { [keyOf(registryDir, bp.id)]: { at: Date.now(), does: whatItDoes(bp), seenBy } } : {}) };
  const kept = Object.fromEntries(Object.entries(all).sort((a, b) => b[1].at - a[1].at).slice(0, 1_000));
  fs.mkdirSync(path.dirname(file()), { recursive: true, mode: 0o700 });
  const temp = `${file()}.${process.pid}.${crypto.randomBytes(3).toString("hex")}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(kept), { mode: 0o600 });
  fs.renameSync(temp, file());
}

/**
 * From the first look to the last only one of the changes that could be taken for each other: the same reading, asked with
 * the same, looking for the same values. Also when several programs make them. All others go on side by side.
 */
export const takeTurn = (domain: string, profile: string, seenBy: SeenBy, asked: Record<string, string>, params: Record<string, unknown>, maxWaitMs: number): Promise<(() => void) | null> => {
  const looksFor = Object.entries(seenBy.facts).sort().map(([fact, input]) => [fact, plain(params[input])]);
  const name = crypto.createHash("sha256").update(JSON.stringify([domain, profile, seenBy.intent, Object.entries(asked).sort(), looksFor])).digest("hex").slice(0, 32);
  return takeFileTurn(path.join(path.dirname(getUserConfigPath()), "turns", `${name}.lock`), { maxWaitMs });
};

/* How it is asked. */

const escaped = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Stands for another number in the address, which is not written down here. */
const ANOTHER = "\u0001";
const asPattern = (text: string) => escaped(text).replaceAll(ANOTHER, "[^/?#&=]+");
const withoutNumbers = (page: string, parts: string[]): string[] => Object.values(numbersIn(page)).reduce((all, number) => all.map((part) => part.replaceAll(number, ANOTHER)), parts);

/** Where a value stands in the address of the page: its parts around it, or why that is not certain. Null when it is not in it. */
function placesIn(address: string, value: string): { parts: string[] } | "unclear" | null {
  for (const written of new Set([value, encodeURIComponent(value)])) {
    const parts = address.split(new RegExp(`(?<![\\p{L}\\p{N}%])${escaped(written)}(?![\\p{L}\\p{N}%])`, "giu"));
    if (parts.length > 1) return { parts };
  }
  let read = address;
  try {
    read = decodeURIComponent(address);
  } catch {
    // It is not written that way.
  }
  // It stands there in another form, or as a piece of something longer, or the address is made of what is entered.
  return [address, read].some((text) => text.toLowerCase().includes(value.toLowerCase())) || address.includes("{{") ? "unclear" : null;
}

/** What the reading action is asked with, for a change with these values on this page. Null when that is not certain. */
export function askedWith(seenBy: SeenBy, params: Record<string, unknown>, page: string | undefined): Record<string, string> | null {
  const asked: Record<string, string> = {};
  for (const [name, from] of Object.entries(seenBy.params)) {
    if ("is" in from) asked[name] = from.is;
    else if ("input" in from) asked[name] = plain(params[from.input]);
    else {
      const [first = "", ...others] = from.parts;
      // Where it stood more than once it has to be the same everywhere again.
      const found = new RegExp(`^${asPattern(first)}([^/?#&=]+)${others.map(asPattern).join("\\1")}$`, "u").exec(page ?? "");
      if (!found) return null;
      try {
        asked[name] = decodeURIComponent(found[1]!);
      } catch {
        return null;
      }
    }
    if (!asked[name]) return null;
  }
  return asked;
}

/** The entries in which everything stands that was entered and is shown there. */
export const showing = (items: Item[], seenBy: SeenBy, params: Record<string, unknown>): Item[] =>
  items.filter((item) => Object.entries(seenBy.facts).every(([fact, input]) => plain(params[input]) !== "" && plain(item[fact]) === plain(params[input])));

/** Which fact of an entry says what was entered where. Only what is certain: by its value, and by its name where that could be several. */
function factsIn(item: Item, values: ReadonlyArray<{ input: string; value: string }>): Record<string, string> {
  const facts: Record<string, string> = {};
  for (const { input, value } of values) {
    const fits = Object.keys(item).filter((fact) => plain(item[fact]) === plain(value));
    const isAlone = fits.length === 1 && values.filter((other) => plain(other.value) === plain(value)).length === 1;
    // A number like 1 stands in many places by chance.
    const fact = isAlone && plain(value).length > 2 ? fits[0] : fits.find((name) => isNamedAlike(name, input));
    if (fact) facts[fact] = input;
  }
  return facts;
}

/** Reads once, right after it was done by hand, and keeps where the entered values stand. */
export async function learnSeenBy(
  said: { intent: string; params?: Record<string, string> },
  done: { entered: ReadonlyArray<{ input: string; value: string }>; page: string },
  reading: Pick<Blueprint, "inputs"> | null,
  read: Read,
): Promise<{ seenBy: SeenBy } | { why: string }> {
  if (!reading) return { why: `there is no saved action ${said.intent} on this site that only reads. Learn it first with webrail_learn` };
  const values = done.entered.filter((e) => plain(e.value) !== "");
  const params: SeenBy["params"] = {};
  for (const [name, raw] of Object.entries(said.params ?? {})) {
    const value = plain(raw);
    if (!value) return { why: `${name} is empty` };
    const inputs = values.filter((e) => plain(e.value) === value);
    const input = inputs.length === 1 ? inputs[0]!.input : inputs.find((e) => isNamedAlike(e.input, name))?.input;
    const place = placesIn(done.page, value);
    if ((inputs.length > 0 && !input) || (input && place !== null && !isNamedAlike(input, name)) || (!input && place === "unclear")) {
      return { why: `it is not certain where ${name} comes from for another one, because "${value.slice(0, 60)}" stands in more than one place. Name a reading that is asked with something else` };
    }
    params[name] = input ? { input } : place && place !== "unclear" ? { parts: withoutNumbers(done.page, place.parts) } : { is: value };
  }
  const missing = Object.entries(reading.inputs).filter(([name, def]) => name !== "limit" && def.required && def.default === undefined && !params[name]).map(([name]) => name);
  if (missing.length > 0) return { why: `${said.intent} also needs ${missing.join(", ")}. Give them in params` };
  const got = await read(said.intent, Object.fromEntries(Object.entries(said.params ?? {}).map(([name, value]) => [name, plain(value)])));
  if (!got.ok) return { why: `${said.intent} could not be read: ${String(got.error ?? "no answer").slice(0, 200)}` };
  // What the reading was asked with stands there in any case.
  const asked = new Set(Object.values(params).flatMap((from) => ("input" in from ? [from.input] : [])));
  const open = values.filter((e) => !asked.has(e.input));
  const facts = (got.items ?? []).map((item) => factsIn(item, open)).reduce((best, next) => (Object.keys(next).length > Object.keys(best).length ? next : best), {});
  if (Object.keys(facts).length === 0) return { why: `nothing that was entered stands with certainty in what ${said.intent} reads now` };
  const shown = new Set(Object.values(facts));
  return { seenBy: { intent: said.intent, params, facts, notShown: open.map((e) => e.input).filter((name) => !shown.has(name)) } };
}

/** Looks a few times until `until`, because a site can need a moment to show a change. */
export async function waitUntilShown(seenBy: SeenBy, params: Record<string, unknown>, asked: Record<string, string>, before: number, until: number, read: Read): Promise<{ shown?: Item; last?: Item; count?: number; why?: string }> {
  let last: Item | undefined;
  let count: number | undefined;
  let why: string | undefined;
  for (const wait of [0, 700, 1_300, 2_000, 4_000]) {
    if (wait > 0 && Date.now() + wait >= until) break;
    if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
    const got = await read(seenBy.intent, asked, Math.max(1_000, until - Date.now()));
    if (!got.ok) {
      why = got.error || "no answer";
      continue;
    }
    why = undefined;
    const items = got.items ?? [];
    const found = showing(items, seenBy, params);
    if (found.length > before) return { shown: found[0]! };
    [last, count] = [items[0], items.length];
  }
  return { ...(last ? { last } : {}), ...(count !== undefined ? { count } : {}), ...(why ? { why } : {}) };
}
