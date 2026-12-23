import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  buildRepairedBlueprint,
  PAGE_CHANGED_RE,
  repairUrls,
  returnsSameList,
} from "../compiler/repair-proposal.js";
import {
  FULL_BLUEPRINTS_DIR,
  isShareDisabledEnv,
  STARTER_BLUEPRINTS_DIR,
} from "../config/user-config.js";
import type { ExtractedItem } from "../engine/extractor.js";
import { canReplaceRequest, losesPages } from "../engine/request-shape.js";
import { WebRailRunner, type RemoteSyncHooks, type RunResult } from "../engine/runner.js";
import { isEffectiveWriteBlueprint, isOfflineMode } from "../engine/safety-policy.js";
import type { SessionManager } from "../engine/session-manager.js";
import { ExecutionLedger } from "../engine/write-guard.js";
import { createPolicyUrlChecker, loadActivePolicy } from "../policy/policy-engine.js";
import type { BlueprintRegistry } from "../registry/store.js";
import { buildSanitizedProofSampleItems, type Blueprint } from "../schema/blueprint.js";
import {
  noteRepair,
  readSiteLog,
  takeSiteNotices,
  updateSiteLog,
  type SiteRecord,
  type SiteState,
} from "./site-log.js";

export { getSiteLogPath, takeSiteNotices } from "./site-log.js";
export type { SiteRecord, SiteState } from "./site-log.js";

/**
 * Keeps the sites a person uses working: once a day each recently used read action is run on this machine,
 * and one whose page changed is repaired before it is needed again.
 *
 * It never runs a write, never signs in by itself, never calls a model, and never replaces an action with
 * something that returns a different list.
 */
export interface SiteRow {
  id: string;
  domain: string;
  intent: string;
  private: boolean;
  version: number;
  usedAt: string;
  /** Times it ran on this machine. */
  runs: number;
  record?: SiteRecord;
}

export interface SiteCheckDeps {
  registry: BlueprintRegistry;
  sync?: RemoteSyncHooks;
  sessionManager?: SessionManager;
  /** Test seams; the defaults run the real thing on this machine. */
  run?: (bp: Blueprint) => Promise<RunResult>;
  rediscover?: (url: string, bp: Blueprint) => Promise<Blueprint | undefined>;
  browserRepair?: (bp: Blueprint) => Promise<Blueprint | undefined>;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const CHECK_AGAIN_AFTER_MS = 20 * 60 * 60 * 1000;
/** News pages replace their whole list within a day; then yesterday's records say nothing about today's. */
const CHECK_FAST_LISTS_AFTER_MS = 4 * 60 * 60 * 1000;
const RECENT_DAYS = 30;
/** The first records are remembered, and looked for in the whole list next time: new ones push them down. */
const RECORDS_REMEMBERED = 10;
const RECORDS_READ = 50;

/** An action that came with the install and still carries the package's date has never been run here. */
function isUnusedStarter(bp: Blueprint): boolean {
  if (bp.source !== "seed") return false;
  try {
    const file = path.join(STARTER_BLUEPRINTS_DIR, `${bp.id.replace("/", "__")}.json`);
    return (JSON.parse(fs.readFileSync(file, "utf-8")) as { updatedAt?: string }).updatedAt === bp.updatedAt;
  } catch {
    return false;
  }
}

/** In a source checkout the folder holds the whole catalog, under version control: nobody's own sites. */
export function isSourceCatalog(registry: BlueprintRegistry): boolean {
  return path.resolve(registry.dir) === FULL_BLUEPRINTS_DIR;
}

/** Actions used in the last month, most recent first. */
export function listMySites(registry: BlueprintRegistry, opts?: { domain?: string }): SiteRow[] {
  const { sites, used } = readSiteLog();
  const wholeCatalog = isSourceCatalog(registry);
  const since = Date.now() - RECENT_DAYS * DAY_MS;
  return registry
    .list(opts?.domain ? { domain: opts.domain } : undefined)
    .filter((bp) => opts?.domain || used[bp.id] || !(wholeCatalog || isUnusedStarter(bp)))
    .map((bp) => ({
      id: bp.id,
      domain: bp.domain,
      intent: bp.intent,
      private: bp.visibility === "private",
      version: bp.version,
      // Saved before uses were counted: the last write is the closest known moment.
      usedAt: used[bp.id]?.lastAt || bp.updatedAt,
      runs: used[bp.id]?.runs ?? 0,
      ...(sites[bp.id] ? { record: sites[bp.id] } : {}),
    }))
    .filter((row) => opts?.domain || Date.parse(row.usedAt) >= since)
    .sort((a, b) => b.usedAt.localeCompare(a.usedAt));
}

export const STATE_LABEL: Record<SiteState, string> = {
  ok: "works",
  fixed: "repaired",
  sign_in: "sign in",
  changed: "changed",
  unreachable: "no answer",
  not_checked: "not checked",
};

export function ago(iso: string): string {
  const minutes = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 60_000));
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours} h ago` : `${Math.round(hours / 24)} days ago`;
}

/** The list a person reads in the terminal. What needs them comes first. */
export function formatSites(rows: SiteRow[]): string {
  if (rows.length === 0) return "No sites used in the last 30 days. Try `webrail run github.com trending_repositories`.";
  const urgency: SiteState[] = ["sign_in", "changed", "unreachable", "fixed", "ok", "not_checked"];
  const rank = (row: SiteRow) => (row.record ? urgency.indexOf(row.record.state) : urgency.length);
  const sorted = [...rows].sort((a, b) => rank(a) - rank(b));
  const width = Math.min(56, Math.max(...rows.map((r) => r.id.length)));
  const lines = sorted.map((row) => {
    const state = row.record ? STATE_LABEL[row.record.state] : "not yet";
    const when = row.record ? ago(row.record.checkedAt) : "";
    const note = row.record?.note && row.record.state !== "ok" ? `\n             ${row.record.note}` : "";
    return `  ${state.padEnd(11)}${row.id.padEnd(width + 2)}${row.private ? "private  " : ""}${when}`.trimEnd() + note;
  });
  const unchecked = rows.filter((r) => !r.record).length;
  return [
    `Your sites (${rows.length} used in the last 30 days)`,
    "",
    ...lines,
    ...(unchecked > 0 ? ["", `${unchecked} not checked yet. Run \`webrail sites check\`.`] : []),
  ].join("\n");
}

function hashed(items: ExtractedItem[]): string[] {
  return items.flatMap((item) => {
    const key = typeof item.url === "string" && item.url ? item.url.split("#")[0] : item.title;
    if (typeof key !== "string" || !key.trim()) return [];
    return [crypto.createHash("sha256").update(key.trim().toLowerCase()).digest("hex").slice(0, 16)];
  });
}

/** The values an action was saved with. Without one for a required input there is nothing to run. */
function savedParams(bp: Blueprint): Record<string, string | number | boolean> | null {
  const params: Record<string, string | number | boolean> = {};
  for (const [name, def] of Object.entries(bp.inputs)) {
    if (name === "limit") params.limit = Math.max(RECORDS_REMEMBERED, Number(def.default) || 0);
    else if (def.default !== undefined) params[name] = def.default;
    else if (def.required) return null;
  }
  return params;
}

/** Runs one definition without touching the saved copy, the usage figures or the trace history. */
async function runQuietly(bp: Blueprint, deps: SiteCheckDeps): Promise<RunResult> {
  const only = Object.create(deps.registry) as BlueprintRegistry;
  only.get = () => bp;
  only.save = (b: Blueprint) => b;
  only.recordTelemetry = (b: Blueprint) => b;
  const runner = new WebRailRunner(only, undefined, {
    ledger: new ExecutionLedger({ persistPath: null }),
    ...(deps.sessionManager ? { sessionManager: deps.sessionManager } : {}),
    disableProjectOverlay: true,
    skipLocalStats: true,
  });
  return runner.run(bp.domain, bp.intent, savedParams(bp) ?? {}, {
    limit: RECORDS_READ,
    noCache: true,
    autoHeal: false,
    allowBrowserFallback: false,
    // A background check must not type anyone's password.
    autoRecoverSession: false,
    debug: true,
    timeoutMs: 15_000,
  });
}

async function rediscoverOverHttp(url: string, bp: Blueprint): Promise<Blueprint | undefined> {
  const { discoverTier15Http } = await import("../compiler/tier15-discovery.js");
  const input = Object.keys(bp.inputs).find((k) => k !== "limit");
  const query = input ? String(savedParams(bp)?.[input] ?? "").trim() : "";
  const found = await discoverTier15Http({
    url,
    intent: bp.intent,
    limit: RECORDS_REMEMBERED,
    timeoutMs: 10_000,
    policyCheck: policyCheck(),
    ...(query ? { query } : {}),
  });
  return found.ok ? found.blueprint : undefined;
}

async function repairInBrowser(bp: Blueprint): Promise<Blueprint | undefined> {
  const { healBlueprint } = await import("../compiler/learner.js");
  const healed = await healBlueprint(bp, savedParams(bp) ?? {}, RECORDS_REMEMBERED, {
    policyCheck: policyCheck(),
    ...(bp.sessionRequired ? { useProfile: true } : {}),
  });
  return healed.ok ? healed.repairedBlueprint : undefined;
}

function pageChanged(res: RunResult): boolean {
  if (res.errorCode && res.errorCode !== "EXECUTION_FAILED") return false;
  return PAGE_CHANGED_RE.test(`${(res.diagnostics ?? []).join(" ")} ${res.error ?? ""}`);
}

function filledFields(items: ExtractedItem[]): string[] {
  const names = new Set<string>();
  for (const item of items) {
    for (const [name, value] of Object.entries(item)) {
      if (value !== null && value !== undefined && value !== "") names.add(name);
    }
  }
  return [...names].sort();
}

function policyCheck(): ((url: string, actionKind: "read" | "write") => void) | undefined {
  const policy = loadActivePolicy();
  return policy ? createPolicyUrlChecker(policy) : undefined;
}

/** Finds a definition that works today and still returns the list this action used to return. */
async function findRepair(
  broken: Blueprint,
  before: SiteRecord | undefined,
  deps: SiteCheckDeps,
  allowBrowser: boolean,
): Promise<{ next?: Blueprint; pulled?: boolean; sawAnotherList: boolean }> {
  const run = deps.run ?? ((bp: Blueprint) => runQuietly(bp, deps));
  let sawAnotherList = false;
  const accept = async (candidate: Blueprint | undefined): Promise<Blueprint | undefined> => {
    if (!candidate?.tier1_http || isEffectiveWriteBlueprint(candidate)) return undefined;
    const res = await run(candidate);
    if (!res.ok) return undefined;
    const filled = filledFields(res.items);
    const complete = (before?.fields ?? []).every((name) => filled.includes(name));
    if (before?.known?.length && complete && returnsSameList(before.known, hashed(res.items))) return candidate;
    sawAnotherList = true;
    return undefined;
  };

  // Someone on the team, or the shared catalog, may have fixed it already.
  const theirs = await deps.sync?.pull?.(broken.domain, broken.intent).catch(() => null);
  if (
    theirs?.tier1_http &&
    theirs.id === broken.id &&
    theirs.visibility === broken.visibility &&
    Boolean(theirs.sessionRequired) === Boolean(broken.sessionRequired) &&
    !isDeepStrictEqual(theirs.tier1_http, broken.tier1_http) &&
    canReplaceRequest(broken, theirs) &&
    !losesPages(broken, theirs)
  ) {
    const next = await accept({
      ...theirs,
      inputs: { ...theirs.inputs, ...broken.inputs },
      outputContract: broken.outputContract,
      ...(broken.tier2_dom ? { tier2_dom: broken.tier2_dom } : {}),
      telemetry: broken.telemetry,
      version: Math.max(theirs.version, broken.version + 1),
    });
    if (next) return { next, pulled: true, sawAnotherList };
  }
  if (!broken.sessionRequired) {
    const rediscover = deps.rediscover ?? rediscoverOverHttp;
    for (const url of repairUrls(broken, savedParams(broken) ?? {})) {
      const proposal = await rediscover(url, broken).catch(() => undefined);
      const built = proposal ? buildRepairedBlueprint(broken, proposal) : undefined;
      const next = built?.ok ? await accept(built.blueprint) : undefined;
      if (next) return { next, sawAnotherList };
    }
  }
  if (allowBrowser) {
    const recorded = await (deps.browserRepair ?? repairInBrowser)(broken).catch(() => undefined);
    const next = await accept(
      recorded && {
        ...recorded,
        id: broken.id,
        domain: broken.domain,
        intent: broken.intent,
        // Whoever could see and run this action before still can, and nobody else.
        visibility: broken.visibility,
        orgId: broken.orgId,
        sessionRequired: broken.sessionRequired,
        inputs: broken.inputs,
        version: broken.version + 1,
      },
    );
    if (next) return { next, sawAnotherList };
  }
  return { sawAnotherList };
}

async function checkSite(
  bp: Blueprint,
  before: SiteRecord | undefined,
  deps: SiteCheckDeps,
  allowBrowser: boolean,
): Promise<SiteRecord> {
  const now = new Date().toISOString();
  const base = {
    checkedAt: now,
    ...(before?.known ? { known: before.known, fields: before.fields } : {}),
    ...(before?.fast ? { fast: true } : {}),
    ...(before?.fixedAt ? { fixedAt: before.fixedAt } : {}),
    ...(before?.repairs ? { repairs: before.repairs } : {}),
  };
  const say = (state: SiteState, note: string): SiteRecord => ({
    ...base,
    state,
    note,
    // Tell a person once per change of state, not every day.
    unread: before?.unread || (before?.state !== state && state !== "unreachable" && state !== "not_checked"),
  });
  if (!bp.tier1_http) return say("not_checked", "Runs in a browser, so it is only checked when you use it.");
  if (!savedParams(bp)) return say("not_checked", "Needs a value to run with, so it is only checked when you use it.");

  const run = deps.run ?? ((b: Blueprint) => runQuietly(b, deps));
  let res = await run(bp);
  if (!res.ok && pageChanged(res)) res = await run(bp); // one odd answer is not a changed page
  if (res.ok) {
    const keys = hashed(res.items);
    return {
      ...base,
      state: "ok",
      ...(keys.length ? { known: keys.slice(0, RECORDS_REMEMBERED), fields: filledFields(res.items) } : {}),
      ...(before?.known?.length && keys.length && !returnsSameList(before.known, keys) ? { fast: true } : {}),
      // A repair the person has not heard about yet is still worth telling.
      ...(before?.unread && before.fixedAt && before.state !== "sign_in" ? { unread: true, note: before.note } : {}),
    };
  }
  if (res.errorCode === "AUTH_REQUIRED") {
    return say("sign_in", `Signed out. Run \`webrail login https://${bp.domain}\`.`);
  }
  if (!pageChanged(res)) return say("unreachable", "The site did not answer normally. It will be tried again.");

  const { next, pulled, sawAnotherList } = await findRepair(bp, before, deps, allowBrowser);
  const current = deps.registry.get(bp.domain, bp.intent, bp.orgId ? { orgId: bp.orgId } : undefined);
  if (!next || !current || current.version !== bp.version) {
    return say(
      "changed",
      sawAnotherList
        ? `The page changed. A list was found, but not clearly the same one. Run \`webrail run ${bp.domain} ${bp.intent}\` and look at the result.`
        : `The page changed and could not be repaired. Run \`webrail compile <url> ${bp.intent}\` on the new page.`,
    );
  }
  updateSiteLog((log) => {
    // Our own save must not look like the person used it.
    log.used[bp.id] ??= { runs: 0, firstAt: bp.updatedAt, lastAt: bp.updatedAt };
    noteRepair(log);
  });
  const saved = deps.registry.save(next);
  if (!pulled) {
    if (saved.visibility === "private") await deps.sync?.pushPrivate?.(saved).catch(() => false);
    else if (!saved.sessionRequired && !isShareDisabledEnv()) {
      await deps.sync?.push?.(saved, buildSanitizedProofSampleItems(saved)).catch(() => false);
    }
  }
  return {
    ...say("fixed", `The page changed; repaired to version ${saved.version}.`),
    unread: true,
    fixedAt: now,
    repairs: (before?.repairs ?? 0) + 1,
  };
}

export interface CheckOptions {
  domain?: string;
  /** Only this action of the domain. */
  intent?: string;
  /** Check now even if it was checked today. */
  force?: boolean;
  maxSites?: number;
  /** Browser repairs allowed in this round. */
  maxBrowserRepairs?: number;
  onResult?: (row: SiteRow) => void;
}

/** Checks what is due. Returns null when another process is already at it. */
export async function checkMySites(deps: SiteCheckDeps, opts: CheckOptions = {}): Promise<SiteRow[] | null> {
  if (isOfflineMode() || (isSourceCatalog(deps.registry) && !opts.domain)) return [];
  const mine = updateSiteLog((file) => {
    if (file.busyUntil && file.busyUntil > Date.now()) return false;
    file.busyUntil = Date.now() + 15 * 60_000;
    return true;
  });
  if (!mine) return null;
  try {
    const due = listMySites(deps.registry, opts.domain ? { domain: opts.domain } : undefined).filter((row) => {
      if (opts.intent && row.intent !== opts.intent) return false;
      const bp = deps.registry.get(row.domain, row.intent);
      if (!bp || isEffectiveWriteBlueprint(bp)) return false;
      const wait = row.record?.fast ? CHECK_FAST_LISTS_AFTER_MS : CHECK_AGAIN_AFTER_MS;
      return opts.force || !row.record || Date.now() - Date.parse(row.record.checkedAt) >= wait;
    });
    let browserRepairs = opts.maxBrowserRepairs ?? 1;
    const done: SiteRow[] = [];
    for (const row of due.slice(0, opts.maxSites ?? due.length)) {
      const bp = deps.registry.get(row.domain, row.intent);
      if (!bp) continue;
      const guarded: SiteCheckDeps = {
        ...deps,
        browserRepair: async (b) => {
          browserRepairs--;
          return (deps.browserRepair ?? repairInBrowser)(b);
        },
      };
      const record = await checkSite(bp, row.record, guarded, browserRepairs > 0).catch(
        (): SiteRecord => ({
          ...(row.record ?? {}),
          state: "unreachable",
          checkedAt: new Date().toISOString(),
          note: "The check itself failed. It will be tried again.",
        }),
      );
      updateSiteLog((file) => {
        file.sites[bp.id] = record;
      });
      const version = deps.registry.get(row.domain, row.intent)?.version ?? row.version;
      const result = { ...row, version, record };
      done.push(result);
      opts.onResult?.(result);
    }
    return done;
  } finally {
    updateSiteLog((file) => {
      delete file.busyUntil;
      const ids = new Set(deps.registry.list().map((bp) => bp.id));
      for (const map of [file.sites, file.used]) {
        for (const id of Object.keys(map)) if (!ids.has(id)) delete map[id];
      }
    });
  }
}

export function areSiteChecksOff(): boolean {
  return /^(?:0|off|false|no)$/i.test((process.env.WEBRAIL_SITE_CHECKS ?? "").trim());
}

/** For programs that stay open, such as the agent server: every hour, check the sites that are due. */
export function startSiteChecks(deps: SiteCheckDeps): () => void {
  if (areSiteChecksOff() || isSourceCatalog(deps.registry) || process.env.VITEST === "true") return () => {};
  const look = () => {
    void checkMySites(deps, { maxSites: 10 }).catch(() => {});
  };
  const first = setTimeout(look, 3 * 60_000);
  const hourly = setInterval(look, 60 * 60_000);
  first.unref();
  hourly.unref();
  return () => {
    clearTimeout(first);
    clearInterval(hourly);
  };
}

interface ToolServer {
  tool: (...args: never[]) => unknown;
}

/** Adds what the person has not heard yet to the next answer their agent gets. */
export function withSiteNotices<T extends ToolServer>(server: T): T {
  const register = (server.tool as (...args: unknown[]) => unknown).bind(server);
  server.tool = ((...args: unknown[]) => {
    const handler = args.pop() as (...a: unknown[]) => Promise<{ content?: Array<{ type: string; text?: string }> }>;
    return register(...args, async (...callArgs: unknown[]) => {
      const answer = await handler(...callArgs);
      let notices: string[] = [];
      try {
        notices = takeSiteNotices();
      } catch {
        // A note about another site must never cost the person this answer.
      }
      if (notices.length > 0 && Array.isArray(answer?.content)) {
        answer.content.push({ type: "text", text: `Tell the user about their saved sites:\n- ${notices.join("\n- ")}` });
      }
      return answer;
    });
  }) as T["tool"];
  return server;
}
