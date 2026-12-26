import type { ExtractedItem } from "../engine/extractor.js";
import { RUNTIME_PLACEHOLDERS } from "../engine/request-shape.js";
import { verifyOutput } from "../engine/extractor.js";
import type { Blueprint } from "../schema/blueprint.js";
import { holdsMore, isSameList } from "./find-records.js";
import type { KnownRun } from "./repair.js";

/**
 * The only way by which another version takes the place of a saved action without somebody asking for it: a repair in a run,
 * behind one, or in the daily check, and a version from the catalog. It is compared with what was right the last time. What
 * cannot be compared is not taken, and the saved action stays as it is.
 */

/** "{{name}}", "{{json:name}}" in a body, and the page that the first step is told to begin with. */
const placesIn = (way: unknown): Set<string> => new Set([...JSON.stringify(way ?? "").matchAll(/\{\{\s*(?:json:\s*)?([\w.-]+)\s*\}\}|"pageInput":"(\w+)"/g)].map((m) => (m[1] ?? m[2])!));

/** Filled in by the runner while it goes through a list, so they need no place. */
const isFilledIn = (name: string, ...all: Blueprint[]): boolean =>
  RUNTIME_PLACEHOLDERS.has(name) || all.some(({ tier1_http: t1 }) => t1?.pagination?.paramName === name || (t1?.nextPage as { param?: string } | undefined)?.param === name);

/** Inputs that had a place in the request or the steps and have none any more. Every value would give the same answer. */
export function lostInputs(old: Blueprint, next: Blueprint): string[] {
  const before = { tier1_http: placesIn(old.tier1_http), tier2_dom: placesIn(old.tier2_dom) };
  return Object.keys(old.inputs).filter(
    (name) =>
      !isFilledIn(name, old, next) &&
      (["tier1_http", "tier2_dom"] as const).some((way) => next[way] && !placesIn(next[way]).has(name) && (old[way] ? before[way].has(name) : before.tier1_http.has(name) || before.tier2_dom.has(name))),
  );
}

/**
 * What the saved action itself returns for the inputs that were right before is still that list. It can have grown. When it
 * holds other entries by now, it has to be about as long as it was.
 */
export function isStillRight(known: KnownRun, items: ExtractedItem[], contract: Blueprint["outputContract"]): boolean {
  if (items.length === 0 || !verifyOutput(items, contract).valid) return false;
  if (!isSameList(known.records, items) && (items.length < (known.total ?? known.records.length) / 2 || holdsMore(known, items))) return false;
  const filled = (name: string): boolean => items.some((item) => String(item[name] ?? "").trim() !== "");
  return Object.keys(Object.assign({}, ...known.records) as object).every((name) => filled(name) || known.records.filter((r) => r[name]).length < known.records.length / 2);
}

/** Why the new version does not take the place of the old one, or null when it does. `items` is what it returned for the inputs of `known`. */
export function whyNotReplaced(old: Blueprint, next: Blueprint, known: KnownRun | undefined, items: ExtractedItem[], about: { isFromCatalog?: boolean; /** No answer for other inputs was compared with it. */ isAlone?: boolean } = {}): string | null {
  const lost = lostInputs(old, next);
  if (lost.length > 0) return `it has no place for ${lost.join(", ")}`;
  // The catalog has compared its version with what was right there. Whoever never ran the action has nothing better.
  if (!known?.records.length) return about.isFromCatalog && items.length > 0 ? null : "nothing is known that was right before";
  if (!isSameList(known.records, items)) return "it does not return what was right before";
  if (holdsMore(known, items, about.isAlone)) return "it returns more than what was right before";
  // Only the first entries were asked for then. What stands after them can belong to the list, or to a box that every page has.
  if (about.isAlone && known.isCut && items.length > known.records.length && Object.keys(old.inputs).some((name) => name !== "limit")) return "nobody knows how long the list was, and there is no answer for other inputs to compare it with";
  return null;
}

interface Shelf {
  get: (domain: string, intent: string, opts?: { orgId?: string }) => Blueprint | undefined;
  save: (bp: Blueprint) => Blueprint;
}

/** Puts it in the place of the old one, or says why not. Nothing is written over a version that was saved in the meantime. */
export function replaceAction(shelf: Shelf, old: Blueprint, next: Blueprint, about: { known: KnownRun | undefined; items: ExtractedItem[]; orgId?: string; isFromCatalog?: boolean; isAlone?: boolean }): { saved: Blueprint } | { why: string } {
  const why = whyNotReplaced(old, next, about.known, about.items, about);
  if (why) return { why };
  const now = shelf.get(old.domain, old.intent, { orgId: about.orgId });
  if (now && now.version !== old.version) return { why: "another version was saved in the meantime" };
  return { saved: shelf.save(next) };
}

/**
 * A repair of an earlier version of this program could write the value of one run into the request, and keep nothing that has a
 * place for it. Such an action gives the same for every value, and so does one that never used what it asks for.
 */
export function hasLostItsInputs(bp: Blueprint): string[] {
  if (bp.source !== "healed" || bp.actionKind === "write") return [];
  const places = placesIn(bp.tier1_http ?? bp.tier2_dom);
  return Object.entries(bp.inputs).flatMap(([name, def]) => (def.required && !isFilledIn(name, bp) && !places.has(name) ? [name] : []));
}
