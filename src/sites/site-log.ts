import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { WEBRAIL } from "../config/own-command.js";
import { loadLocalStats } from "../config/local-stats.js";
import { getUserConfigPath, withExclusiveFileLock } from "../config/user-config.js";
import { getDefaultSessionsDir } from "../engine/session-manager.js";

/**
 * What a person has built up on this machine: which sites they use, whether those still work, and what
 * webrail did for them. One private file next to the config; nothing in it is ever sent anywhere.
 */
export type SiteState = "ok" | "fixed" | "sign_in" | "changed" | "unreachable" | "not_checked";

export interface SiteRecord {
  state: SiteState;
  checkedAt: string;
  /** One sentence for a person: what happened, or what to do. */
  note?: string;
  /** Hashes of the records last returned, to tell a repaired list from a different one. */
  known?: string[];
  /** Fields that had a value then; a repair has to bring all of them back. */
  fields?: string[];
  /** The list was replaced between two healthy checks, so it is checked more often. */
  fast?: boolean;
  fixedAt?: string;
  repairs?: number;
  /** Set until the person has been told once. */
  unread?: boolean;
}

export interface SiteUse {
  runs: number;
  firstAt: string;
  lastAt: string;
  /** Runs per project folder, to suggest saving an action where it is used repeatedly. */
  projects?: Record<string, number>;
}

export interface Week {
  startedAt: string;
  /** The lifetime figures when it began. The week is what was added since, so the two always agree. */
  before: WeekFigures;
  repairs: number;
}

export interface WeekFigures {
  tasks: number;
  savedMs: number;
  savedUsd: number;
}

export interface SiteLog {
  version: 1;
  sites: Record<string, SiteRecord>;
  used: Record<string, SiteUse>;
  week?: Week;
  /** Told once with the next answer. */
  news?: string[];
  /** News of a job that was done signed in, and where those sign-ins lie. They are only for whoever uses the same. */
  signedInNews?: { text: string; signInsAt: string }[];
  /** One process sweeps at a time. */
  busyUntil?: number;
}

const WEEK_MS = 7 * 24 * 60 * 60 * 1000;
const RUNS_WORTH_A_SUMMARY = 5;
const RUNS_BEFORE_SUGGESTING_PROJECT = 3;
const MAX_PROJECTS_PER_SITE = 5;
const MAX_SITES = 1_000;

export function getSiteLogPath(): string {
  return path.join(path.dirname(getUserConfigPath()), "site-health.json");
}

/** Tests that did not ask for their own folder must not read or write the developer's. */
function isOff(): boolean {
  return process.env.VITEST === "true" && !process.env.WEBRAIL_CONFIG_PATH;
}

export function readSiteLog(): SiteLog {
  if (!isOff()) {
    try {
      const raw = JSON.parse(fs.readFileSync(getSiteLogPath(), "utf-8")) as SiteLog;
      if (raw?.version === 1 && raw.sites && typeof raw.sites === "object") return { ...raw, used: raw.used ?? {} };
    } catch {
      // Missing or unreadable: start over. Only history is lost, never an action.
    }
  }
  return { version: 1, sites: {}, used: {} };
}

export function updateSiteLog<T>(change: (log: SiteLog) => T): T {
  if (isOff()) return change(readSiteLog());
  const target = getSiteLogPath();
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  return withExclusiveFileLock(target, () => {
    const log = readSiteLog();
    const result = change(log);
    const tmp = `${target}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(log, null, 2) + "\n", { encoding: "utf-8", mode: 0o600 });
    fs.renameSync(tmp, target);
    return result;
  });
}

function count(n: number, one: string): string {
  return `${n.toLocaleString("en-US")} ${one}${n === 1 ? "" : "s"}`;
}

export function formatTime(ms: number): string {
  const minutes = ms / 60_000;
  if (minutes < 1) return `${Math.round(ms / 1000)} seconds`;
  if (minutes < 90) return count(Math.round(minutes), "minute");
  return `${(minutes / 60).toFixed(1)} hours`;
}

export function formatUsd(usd: number): string {
  return `$${usd.toFixed(2)}`;
}

/** The repository a folder belongs to, or nothing when the work is not in one. */
export function findProjectRoot(cwd: string): string | undefined {
  let dir = path.resolve(cwd);
  for (;;) {
    if (fs.existsSync(path.join(dir, ".git"))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

function isSavedInProject(project: string, id: string): boolean {
  const tools = path.join(project, ".webrail", "tools");
  try {
    return fs.readdirSync(tools).some((file) => {
      if (!file.endsWith(".json")) return false;
      const { domain, intent } = JSON.parse(fs.readFileSync(path.join(tools, file), "utf-8")) as Record<string, string>;
      return `${domain}/${intent}` === id;
    });
  } catch {
    return false;
  }
}

function lifetime(): WeekFigures {
  const stats = loadLocalStats();
  return { tasks: stats.totalCalls, savedMs: stats.estimatedMsSaved, savedUsd: stats.estimatedUsdSaved };
}

export function weekFigures(week: Week): WeekFigures {
  const now = lifetime();
  return {
    tasks: Math.max(0, now.tasks - week.before.tasks),
    savedMs: Math.max(0, now.savedMs - week.before.savedMs),
    savedUsd: Math.max(0, now.savedUsd - week.before.savedUsd),
  };
}

function startWeek(now: Date): Week {
  const { firstUsedAt, totalCalls } = loadLocalStats();
  const isNewcomer = totalCalls === 0 || now.getTime() - Date.parse(firstUsedAt) < WEEK_MS;
  return {
    startedAt: isNewcomer && totalCalls > 0 ? firstUsedAt : now.toISOString(),
    before: isNewcomer ? { tasks: 0, savedMs: 0, savedUsd: 0 } : lifetime(),
    repairs: 0,
  };
}

/** Closes a finished week and queues its summary. */
function turnWeek(log: SiteLog, now: Date): Week {
  const week = log.week?.before ? log.week : undefined;
  if (week && now.getTime() - Date.parse(week.startedAt) < WEEK_MS) return week;
  const done = week && weekFigures(week);
  if (week && done && done.tasks >= RUNS_WORTH_A_SUMMARY) {
    const repaired = week.repairs > 0 ? `, and ${count(week.repairs, "page")} repaired before you needed it` : "";
    (log.news ??= []).push(
      `Last week webrail did ${count(done.tasks, "web task")} for you: about ${formatTime(done.savedMs)} and ${formatUsd(done.savedUsd)} of AI cost saved${repaired}. Your sites: ${WEBRAIL}`,
    );
  }
  return (log.week = startWeek(now));
}

export interface SiteRun {
  blueprintId: string;
  cwd?: string;
}

/** Called once for every successful run, whichever program started it, before the run is added to the figures. */
export function noteSiteUse(run: SiteRun): void {
  if (/^(?:1|true)$/.test(process.env.WEBRAIL_DISABLE_STATS ?? "")) return;
  try {
    const now = new Date();
    updateSiteLog((log) => {
      const first = Object.keys(log.used).length === 0;
      const use = (log.used[run.blueprintId] ??= { runs: 0, firstAt: now.toISOString(), lastAt: "" });
      use.runs += 1;
      use.lastAt = now.toISOString();
      if (first) {
        (log.news ??= []).push(
          `${run.blueprintId} is saved as your first site. Next time it opens directly. While your agent is open, webrail checks it once a day and repairs it if the page changes. See your sites: ${WEBRAIL}`,
        );
      }
      const project = run.cwd ? findProjectRoot(run.cwd) : undefined;
      if (project && (use.projects?.[project] !== undefined || Object.keys(use.projects ?? {}).length < MAX_PROJECTS_PER_SITE)) {
        const here = ((use.projects ??= {})[project] ?? 0) + 1;
        use.projects[project] = here;
        if (here === RUNS_BEFORE_SUGGESTING_PROJECT && !isSavedInProject(project, run.blueprintId)) {
          (log.news ??= []).push(
            `You have used ${run.blueprintId} ${here} times in ${path.basename(project)}. Run \`${WEBRAIL} promote ${run.blueprintId}\` to save it in the repository, so everyone who pulls it has it too.`,
          );
        }
      }
      turnWeek(log, now);
      const ids = Object.keys(log.used);
      if (ids.length > MAX_SITES) {
        ids.sort((a, b) => log.used[a]!.lastAt.localeCompare(log.used[b]!.lastAt));
        for (const id of ids.slice(0, ids.length - MAX_SITES)) delete log.used[id];
      }
    });
  } catch {
    // Keeping a history must never fail the run it describes.
  }
}

/** A run found the page changed and could not repair it. An agent is asked to, now or in a later session. */
/** Its page was another one when somebody looked last, and nobody has repaired it since. */
export const isKnownBroken = (id: string): boolean => readSiteLog().sites[id]?.state === "changed";

/** It gave a right answer just now. Nobody is asked to repair it any more. */
export function noteWorks(id: string): void {
  if (/^(?:1|true)$/.test(process.env.WEBRAIL_DISABLE_STATS ?? "")) return;
  try {
    if (!isKnownBroken(id)) return;
    updateSiteLog((log) => {
      const { note: _note, unread: _unread, ...was } = log.sites[id] ?? { state: "ok", checkedAt: "" };
      log.sites[id] = { ...was, state: "ok", checkedAt: new Date().toISOString() };
    });
  } catch {
    // It is looked at again the next time.
  }
}

export function noteBroken(id: string): void {
  if (/^(?:1|true)$/.test(process.env.WEBRAIL_DISABLE_STATS ?? "")) return;
  try {
    updateSiteLog((log) => {
      log.sites[id] = { ...(log.sites[id] ?? {}), state: "changed", checkedAt: new Date().toISOString(), note: PAGE_CHANGED_NOTE };
    });
  } catch {
    // The answer of the run says the same.
  }
}

/** An action that reads another address than before: the person hears where it reads now. */
export function noteMoved(id: string, to: string, version: number): void {
  if (/^(?:1|true)$/.test(process.env.WEBRAIL_DISABLE_STATS ?? "")) return;
  try {
    updateSiteLog((log) => {
      const now = new Date().toISOString();
      log.sites[id] = { ...(log.sites[id] ?? {}), state: "fixed", checkedAt: now, fixedAt: now, note: repairNote(version, to), unread: true };
    });
  } catch {
    // The repair itself is saved.
  }
}

export function repairNote(version: number, movedTo?: string, why = "The page changed"): string {
  return `${movedTo ? `The page moved to ${movedTo}` : why}; repaired to version ${version}.`;
}

export const PAGE_CHANGED_NOTE = "The page changed too much to be repaired without looking at it. Your agent repairs it the next time it uses webrail.";

export function noteRepair(log: SiteLog): void {
  turnWeek(log, new Date()).repairs += 1;
}

/** What a person has not been told yet. Told once. With an agent at hand, a page that only needs a repair is its job. */
export function takeSiteNotices(opts: { agentRepairs?: boolean } = {}): string[] {
  const { sites, news, signedInNews = [] } = readSiteLog();
  const isMine = (one: { signInsAt: string }): boolean => one.signInsAt === getDefaultSessionsDir();
  const isNews = (r: SiteRecord) => Boolean(r.unread) && !(opts.agentRepairs && r.state === "changed");
  if (!news?.length && !signedInNews.some(isMine) && !Object.values(sites).some((r) => isNews(r) && r.note)) return [];
  return updateSiteLog((log) => {
    const lines = Object.entries(log.sites).flatMap(([id, record]) => {
      if (!isNews(record)) return [];
      delete record.unread;
      return record.note ? [`${id}: ${record.note}`] : [];
    });
    lines.push(...(log.news ?? []), ...(log.signedInNews ?? []).filter(isMine).map((one) => one.text));
    delete log.news;
    if (log.signedInNews) log.signedInNews = log.signedInNews.filter((one) => !isMine(one));
    return lines;
  });
}
