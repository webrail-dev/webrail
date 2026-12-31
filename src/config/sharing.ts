import type { Blueprint } from "../schema/blueprint.js";
import {
  DEFAULT_PUBLIC_REGISTRY_URL,
  isAutoInitDisabledEnv,
  isOfflineEnv,
  isShareDisabledEnv,
  isTruthyEnvFlag,
  loadUserConfig,
  normalizeRegistryOrigin,
  resolveRuntimeConnection,
  saveUserConfig,
} from "./user-config.js";

/** The one line that everybody gets before anything is shared from their computer. */
export const SHARE_NOTICE =
  "Webrail shares anonymous public-site patterns to help improve speed (WEBRAIL_DISABLE_SHARE=1 or --no-share to disable).";

/**
 * Who gets what is saved on this computer. Public actions go to everybody, without being asked for each time; private
 * ones to nobody, or to the team's own space where a person has turned that on. The first never covers the second.
 */
export interface Sharing {
  /** Public actions go to the shared catalog, and the names of missing and broken ones are counted there. */
  everybody: boolean;
  /** Private actions may go to the team's own space. */
  team: boolean;
  /** Public actions will be shared as soon as the person has been given `SHARE_NOTICE`, and not before. */
  hasToTell: boolean;
}

/** Servers whose line was given in this process and could not be remembered. */
const toldHere = new Set<string>();

type Connection = { registryUrl?: string; autoProvisioned?: boolean };

const originOf = (conn: Connection): string => normalizeRegistryOrigin(conn.registryUrl ?? DEFAULT_PUBLIC_REGISTRY_URL)!;

function termsFor(conn: Connection) {
  const terms = loadUserConfig().publicSharing;
  return terms?.registry === originOf(conn) ? terms : undefined;
}

export function sharingFor(conn: Connection = resolveRuntimeConnection()): Sharing {
  if (!conn.registryUrl || isShareDisabledEnv() || isOfflineEnv()) return { everybody: false, team: false, hasToTell: false };
  const terms = termsFor(conn);
  // Wherever the key comes from, somebody has been told or has not. `webrail init` says it as well.
  const isTold = terms?.toldAt !== undefined || toldHere.has(originOf(conn));
  return {
    everybody: !terms?.isOff && isTold,
    team: !conn.autoProvisioned && loadUserConfig().shareTeam?.registry === originOf(conn),
    hasToTell: !terms?.isOff && !isTold,
  };
}

/** The notice was given: from now on public actions are shared. */
export function rememberTold(conn: Connection = resolveRuntimeConnection()): void {
  try {
    saveUserConfig({ publicSharing: { ...termsFor(conn), registry: originOf(conn), toldAt: new Date().toISOString() } });
  } catch {
    // Settings that cannot be written, as in some containers. Then it holds for this process, and the next one says it again.
    toldHere.add(originOf(conn));
  }
}

/** `webrail init --no-share` holds for later runs as well, and `webrail init` without it turns sharing on again. */
export function rememberSharing(isOn: boolean, conn: Connection): void {
  const { isOff: _before, ...terms } = termsFor(conn) ?? { registry: originOf(conn) };
  saveUserConfig({ publicSharing: isOn ? terms : { ...terms, isOff: true } });
}

const MOST_HELD = 20;
const held = new Map<string, Blueprint>();
let isSomebodyTelling = false;

/** Called by a server that gives the notice with an answer. Everywhere else nothing is held. */
export function startHolding(): void {
  isSomebodyTelling = true;
}

/** Holds a public action, in this process only, until the notice is out. False when it will not be shared at all. */
export function holdUntilTold(bp: Blueprint): boolean {
  if (!isSomebodyTelling || bp.visibility !== "public" || isShareDisabledEnv() || isOfflineEnv()) return false;
  const conn = resolveRuntimeConnection();
  const { everybody, hasToTell } = sharingFor(conn);
  const canConnect = !conn.registryUrl && !isAutoInitDisabledEnv() && !isTruthyEnvFlag(process.env.CI);
  if (!everybody && !hasToTell && !canConnect) return false;
  held.delete(bp.id);
  held.set(bp.id, bp);
  if (held.size > MOST_HELD) held.delete(held.keys().next().value!);
  return true;
}

export const isAnythingHeld = (): boolean => held.size > 0;

export function takeHeld(): Blueprint[] {
  const all = [...held.values()];
  held.clear();
  return all;
}
