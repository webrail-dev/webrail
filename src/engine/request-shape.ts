import type { Blueprint } from "../schema/blueprint.js";

const PLACEHOLDER_RE = /\{\{\s*(?:json:)?([a-zA-Z0-9_]+)\s*\}\}/g;

/** Filled in by the runner, so an action does not have to declare or use them. */
export const RUNTIME_PLACEHOLDERS: ReadonlySet<string> = new Set(["limit", "page", "offset"]);

/** Names of the inputs an action's direct request really uses. */
export function requestPlaceholders(bp: Blueprint): Set<string> {
  const t1 = bp.tier1_http;
  const names = new Set<string>();
  for (const template of [t1?.urlTemplate, t1?.bodyTemplate, ...Object.values(t1?.queryParams ?? {})]) {
    for (const match of (template ?? "").matchAll(PLACEHOLDER_RE)) names.add(match[1]!);
  }
  // The runner fills these in while it goes through the pages of a list.
  if (t1?.pagination) names.delete(t1.pagination.paramName);
  if (t1?.nextPage?.from === "json_cursor") names.delete(t1.nextPage.param);
  return names;
}

export function withoutPlaceholders(template: string, replacement: string): string {
  return template.replace(PLACEHOLDER_RE, replacement);
}

/**
 * True when `next` can take over from `current` without anyone losing something: it uses every input
 * `current` uses (otherwise it would silently ignore what the user asked for) and returns every field.
 */
export function canReplaceRequest(current: Blueprint, next: Blueprint): boolean {
  const nextInputs = requestPlaceholders(next);
  for (const name of requestPlaceholders(current)) {
    if (!RUNTIME_PLACEHOLDERS.has(name) && !nextInputs.has(name)) return false;
  }
  const nextFields = next.tier1_http?.fields ?? {};
  return [
    ...Object.keys(current.tier1_http?.fields ?? {}),
    ...current.outputContract.requiredFields,
  ].every((name) => name in nextFields);
}

/** True when the current version goes on to the next pages of its list and the new version would not. */
export function losesPages(current: Blueprint, next: Blueprint): boolean {
  const pages = (bp: Blueprint) => Boolean(bp.tier1_http?.pagination ?? bp.tier1_http?.nextPage);
  return pages(current) && !pages(next);
}

/** What counts pages and entries. A very large one makes some sites build a very large page. */
const COUNTS = /^(?:page|p|pg|offset|start|from|skip|limit|count|size|rows|n|first|per_?page|page_?size|max_?results|hits_?per_?page|page_?number|page_?no)$/i;

/**
 * A value of the same form that surely names nothing. What a site shows for it belongs to nobody: a box of other things, the
 * front page, or what it always shows.
 */
export function namesNothing(value: string): string {
  let i = 0;
  const next = (from: string) => from[i++ % from.length]!;
  const other = value.trim().slice(0, 60).replace(/[\p{L}\p{N}]/gu, (sign) => (/\p{N}/u.test(sign) ? next("9738264") : /\p{Lu}/u.test(sign) ? next("QZXVKJW") : next("qzxvkjw")));
  return `${other}${/\p{N}$/u.test(value.trim()) ? "97382" : /\p{Lu}$/u.test(value.trim()) ? "QZXVK" : "qzxvk"}`;
}

/**
 * The same request for something that does not exist, or null where that is not asked: with a body, without an input, and
 * where the value counts something. `names`: the inputs that are to name nothing, all of them when left out.
 */
export function forNothing(bp: Blueprint, params: Record<string, unknown>, names?: string[]): Record<string, string | number | boolean> | null {
  const t1 = bp.tier1_http;
  if (!t1 || t1.method !== "GET" || bp.actionKind === "write") return null;
  const used = [...requestPlaceholders(bp)].filter((name) => !RUNTIME_PLACEHOLDERS.has(name) && params[name] !== undefined && String(params[name]).trim() !== "" && (!names || names.includes(name)));
  if (used.length === 0) return null;
  const pairs = [...[...t1.urlTemplate.matchAll(/[?&]([^=&]+)=([^&]*)/g)].map(([, key, value]) => [key!, value!] as const), ...Object.entries(t1.queryParams ?? {})];
  const isCount = (name: string) => COUNTS.test(name) || pairs.some(([key, value]) => value.includes(`{{${name}}}`) && COUNTS.test(key));
  if (used.some(isCount)) return null;
  return { ...(params as Record<string, string | number | boolean>), ...Object.fromEntries(used.map((name) => [name, namesNothing(String(params[name]))])) };
}
