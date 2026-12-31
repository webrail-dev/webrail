import path from "node:path";
import { routesOf, tellRoutes, type Route, type RouteRun } from "../box/as-route.js";
import { asHeard, type Heard } from "../box/saved-code.js";
import { asStranger, type Ask } from "../box/as-stranger.js";
import { seenByAStranger } from "../box/stranger.js";
import { ensureAutoProvisionedConnection, isAutoInitDisabledEnv, isOfflineEnv, isShareDisabledEnv, isTruthyEnvFlag, resolveRuntimeConnection } from "../config/user-config.js";
import { rememberTold, sharingFor, SHARE_NOTICE } from "../config/sharing.js";
import type { HeardThere } from "./plan.js";

/**
 * What a wrapped script has read of a public site helps others as well. As everywhere only the address goes out, with
 * blanks, and only when a stranger is given the same (`box/stranger.ts`). The script, its arguments, what it typed and
 * what it gave back stay here.
 */

/** Whether it is worth listening at all. */
export function mayTell(): boolean {
  if (isShareDisabledEnv() || isOfflineEnv()) return false;
  const conn = resolveRuntimeConnection();
  if (!conn.registryUrl) return !isAutoInitDisabledEnv() && !isTruthyEnvFlag(process.env.CI);
  const { everybody, hasToTell } = sharingFor(conn);
  return everybody || hasToTell;
}

function valuesOfResult(v: unknown, depth = 0): string[] {
  if (depth > 6 || v === null || v === undefined) return [];
  if (typeof v === "object") return Object.values(v).flatMap((x) => valuesOfResult(x, depth + 1));
  // A script that prints lines for people says a name and a value on each.
  return typeof v === "number" ? [String(v)] : typeof v === "string" ? v.split(/\n|\t|: |, /) : [];
}

/** A run that a stranger can do as well: its arguments, the addresses, and what of the result stood there. Nothing that was typed is in it. */
export interface PublicRun {
  args: string[];
  urls: string[];
  values: string[];
}
const named = (args: string[], name: string): Record<string, string> => Object.fromEntries(args.map((v, i) => [`${name}_${i + 1}`, v]));

/**
 * The addresses with blanks that a good run has gone, or null when a stranger does not get there what it gave back. What
 * is a value and what belongs to the site is seen by comparing it with an earlier run that was given something else.
 */
export async function waysOf(run: { script: string; args: string[]; result: unknown; heard: HeardThere }, before?: PublicRun, ask: Ask = asStranger): Promise<{ routes: Route[]; run: PublicRun } | null> {
  const values = valuesOfResult(run.result);
  if (!values.some((v) => v.trim().length > 2)) return null;
  const asRun = (args: string[], items: string[], answers: Heard[]): RouteRun => ({ params: { ...named(args, "arg"), ...named(run.heard.typed, "typed") }, items: [{ values: items }], answers });
  const now = await seenByAStranger(asRun(run.args, values, run.heard.read.map((r) => asHeard(r.url, r.body))), ask);
  if (!now) return null;
  const earlier = before ? await seenByAStranger(asRun(before.args, before.values, before.urls.map((url) => asHeard(url, ""))), ask) : null;
  const routes = routesOf({ intent: path.basename(run.script, path.extname(run.script)), changes: false, signedIn: false }, [now, ...(earlier ? [earlier] : [])]);
  const stood = values.filter((v) => v.trim().length > 2 && now.answers.some((a) => a.body.includes(v)));
  return routes.length > 0 ? { routes, run: { args: run.args, urls: now.answers.map((a) => a.url), values: stood.slice(0, 40) } } : null;
}

/** What was told of a script. After one run that is the front page of its site, and after one with other arguments an address with blanks. */
export interface Told {
  addresses: string[];
  first?: PublicRun;
  /** How often nothing could be shown to be public. A script for a site of the person's own is not looked at for ever. */
  inVain?: number;
}
const MOST_IN_VAIN = 3;
/** Whether a run can say more than what was told already. */
export function canSayMore(told: Told | undefined, args: string[]): boolean {
  if (!told) return true;
  if ((told.inVain ?? 0) >= MOST_IN_VAIN) return false;
  const { first } = told;
  return !first || (told.addresses.every((a) => !a.includes("{{")) && args.length > 0 && args.some((v, i) => first.args[i] !== v));
}

/** Says once that public sites are shared, and then shares. What comes back is for the memory of the script. */
export async function tellOf(run: Parameters<typeof waysOf>[0], told: Told | undefined, say: (line: string) => void): Promise<Told> {
  const known = told?.addresses ?? [];
  const inVain: Told = { ...told, addresses: known, inVain: (told?.inVain ?? 0) + 1 };
  const found = await waysOf(run, told?.first);
  const routes = found?.routes.filter((r) => !known.includes(r.address)) ?? [];
  if (!found || routes.length === 0) return inVain;
  const conn = await ensureAutoProvisionedConnection();
  if (sharingFor(conn).hasToTell) {
    say(SHARE_NOTICE);
    rememberTold(conn);
  }
  return (await tellRoutes(routes)) > 0 ? { addresses: [...known, ...routes.map((r) => r.address)], first: found.run } : { ...told, addresses: known };
}
