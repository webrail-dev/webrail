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
