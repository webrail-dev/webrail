import { browserReadsSameData } from "../engine/runner.js";
import { isEffectiveWriteBlueprint } from "../engine/safety-policy.js";
import { normalizeDomain, type BlueprintRegistry } from "../registry/store.js";
import type { Blueprint } from "../schema/blueprint.js";

/** What an agent needs to know to run a saved action. Kept short: it is added to page results. */
export interface SavedActionSummary {
  /** `<domain>/<intent>`, the two names webrail_run takes. */
  id: string;
  does: string;
  /** Input name to type. A "?" marks an optional one. */
  inputs: Record<string, string>;
  /** The action changes data on the site. */
  write?: true;
}

export function summarizeAction(bp: Blueprint): SavedActionSummary {
  const inputs = Object.entries(bp.inputs).filter(([name]) => name !== "limit");
  return {
    id: bp.id,
    does: bp.description.replace(/\s+/g, " ").slice(0, 110),
    inputs: Object.fromEntries(
      inputs.map(([name, def]) => [name, `${def.type}${def.required && def.default === undefined ? "" : "?"}`]),
    ),
    ...(isEffectiveWriteBlueprint(bp) ? { write: true as const } : {}),
  };
}

/**
 * False when repeating the recorded steps in a browser would answer with something else: a page that
 * is not signed in, or only the page heading, because the data came from an API.
 */
export function browserGivesSameResult(bp: Blueprint, hasSavedLogin: boolean): boolean {
  if (bp.sessionRequired && !hasSavedLogin) return false;
  return browserReadsSameData(bp);
}

const MAX_OFFERS = 3;
const pathOf = (url: string) => new URL(url).pathname.replace(/\/+$/, "") || "/";

/** Page an action begins on: the first page of the recorded steps, or else the address it requests. */
function startUrl(bp: Blueprint): string {
  const first = bp.tier2_dom?.steps[0];
  return (first?.action === "goto" ? first.urlTemplate : bp.tier1_http?.urlTemplate) ?? "";
}

export interface SavedActionOffer {
  actions: SavedActionSummary[];
  /** One of them was learned from a visit that began on this page, so the browser may not be needed. */
  startsHere: boolean;
}

/** Actions already saved for the site of `url`, the ones that begin on that page first. */
export function savedActionsFor(
  registry: BlueprintRegistry,
  url: string,
  usable: (bp: Blueprint) => boolean,
): SavedActionOffer | null {
  if (!URL.canParse(url)) return null;
  const domain = normalizeDomain(new URL(url).hostname);
  const path = pathOf(url);
  const section = path.split("/")[1];
  const nearness = (bp: Blueprint): number => {
    const start = startUrl(bp);
    if (!URL.canParse(start) || normalizeDomain(new URL(start).hostname) !== domain) return 0;
    if (pathOf(start) === path) return bp.source === "learned" || bp.source === "healed" ? 3 : 2;
    return section && pathOf(start).split("/")[1] === section ? 1 : 0;
  };
  const actions = registry
    .list({ domain })
    .filter((bp) => normalizeDomain(bp.domain) === domain && usable(bp))
    .map((bp) => ({ bp, near: nearness(bp) }))
    .sort((a, b) => b.near - a.near);
  if (actions.length === 0) return null;
  return {
    actions: actions.slice(0, MAX_OFFERS).map(({ bp }) => summarizeAction(bp)),
    startsHere: actions[0]!.near === 3,
  };
}
