import os from "node:os";
import path from "node:path";
import { WEBRAIL } from "../config/own-command.js";
import { listCode } from "../box/saved-code.js";
import { findConnectedAgents } from "../cli/doctor.js";
import { loadLocalStats } from "../config/local-stats.js";
import { isEffectiveWriteBlueprint } from "../engine/safety-policy.js";
import type { SessionManager, SessionMetadata } from "../engine/session-manager.js";
import { loadProjectTools } from "../lockfile/promoter.js";
import type { BlueprintRegistry } from "../registry/store.js";
import { ago, listMySites, STATE_LABEL, type SiteRow } from "./my-sites.js";
import { findProjectRoot, formatTime, formatUsd, readSiteLog, weekFigures, type WeekFigures } from "./site-log.js";

/** Everything a person has built up with webrail, in one piece: the same data for terminal, agent and page. */
export interface Home {
  tasks: number;
  /** Measured time of those tasks. */
  spentMs: number;
  /** Estimates of what a browser agent would have added. */
  savedMs: number;
  savedUsd: number;
  week?: WeekFigures & { repairs: number };
  sites: HomeSite[];
  needsYou: Array<{ what: string; why: string; command: string }>;
  signIns: Array<{ domain: string; profile: string; status: SessionMetadata["status"]; until?: string }>;
  agents: string[];
  project?: { name: string; saved: number };
}

export interface HomeSite extends SiteRow {
  inputs: string[];
  /** Changes something on the site, such as a cart or a form. */
  write: boolean;
  savedInProject: boolean;
  /** Saved on this computer as code, from something the agent of the person has done. */
  taught?: true;
}

const REPAIR_IS_NEWS_MS = 7 * 24 * 60 * 60 * 1000;

export function buildHome(
  registry: BlueprintRegistry,
  opts: { sessionManager?: Pick<SessionManager, "list">; cwd?: string; homeDir?: string } = {},
): Home {
  const stats = loadLocalStats();
  const { week } = readSiteLog();
  const root = findProjectRoot(opts.cwd ?? process.cwd());
  const projectTools = root ? loadProjectTools(root) : [];
  const inProject = new Set(projectTools.map((t) => `${t.domain}/${t.intent}`));
  // What changed comes first: what needs the person, then what was repaired this week, then what they use most.
  const rank = ({ record }: SiteRow) =>
    record?.state === "sign_in" || record?.state === "changed"
      ? 0
      : record?.fixedAt && Date.now() - Date.parse(record.fixedAt) < REPAIR_IS_NEWS_MS
        ? 1
        : 2;
  const rows = listMySites(registry).sort((a, b) => rank(a) - rank(b) || b.runs - a.runs);
  const sites = rows.map((row): HomeSite => {
    const bp = registry.get(row.domain, row.intent);
    return {
      ...row,
      inputs: Object.keys(bp?.inputs ?? {}).filter((name) => name !== "limit"),
      write: !bp || isEffectiveWriteBlueprint(bp),
      savedInProject: inProject.has(row.id),
    };
  });
  for (const c of listCode().sort((a, b) => b.savedAt.localeCompare(a.savedAt))) {
    sites.push({
      id: `${c.domain}/${c.intent}`, domain: c.domain, intent: c.intent, private: true, version: c.version, usedAt: c.savedAt, runs: 0,
      inputs: Object.keys(c.inputs), write: c.changes, savedInProject: false, taught: true,
    });
  }
  let signIns: Home["signIns"] = [];
  try {
    signIns = (opts.sessionManager?.list() ?? []).map((s) => ({
      domain: s.domain,
      profile: s.profile,
      status: s.status,
      ...(s.latestExpiryAt ? { until: s.latestExpiryAt } : {}),
    }));
  } catch {
    // Without the key the saved sign-ins cannot be read; the rest of the page still can.
  }
  const agents = findConnectedAgents(opts.homeDir ?? os.homedir());

  const needsYou: Home["needsYou"] = [];
  const signedOut = new Set<string>();
  for (const s of signIns) {
    if (s.status !== "expired" && s.status !== "needs_mfa") continue;
    signedOut.add(s.domain);
    needsYou.push({
      what: s.domain,
      why: s.status === "needs_mfa" ? "waits for a code from you" : "signed out",
      command: `${WEBRAIL} login https://${s.domain}`,
    });
  }
  for (const { id, domain, record } of sites) {
    if (record?.state === "sign_in" && !signedOut.has(domain)) {
      needsYou.push({ what: id, why: "signed out", command: `${WEBRAIL} login https://${domain}` });
    }
  }
  if (sites.length > 0 && agents.length === 0) {
    needsYou.push({ what: "Your agent", why: "is not connected yet", command: `${WEBRAIL} init` });
  }

  return {
    tasks: stats.totalCalls,
    spentMs: stats.totalLatencyMs,
    savedMs: stats.estimatedMsSaved,
    savedUsd: stats.estimatedUsdSaved,
    ...(week?.before ? { week: { ...weekFigures(week), repairs: week.repairs } } : {}),
    sites,
    needsYou,
    signIns,
    agents,
    ...(root ? { project: { name: path.basename(root), saved: projectTools.length } } : {}),
  };
}

function times(n: number): string {
  return n === 0 ? "" : n === 1 ? "used once" : `used ${n} times`;
}

/** What `webrail` prints for someone who already uses it. */
export function formatHome(home: Home, opts: { maxSites?: number } = {}): string {
  const shown = home.sites.slice(0, opts.maxSites ?? 12);
  const width = Math.min(52, Math.max(0, ...shown.map((s) => s.id.length), ...home.needsYou.map((n) => n.what.length)));
  const lines = [
    `webrail has done ${home.tasks.toLocaleString("en-US")} web task${home.tasks === 1 ? "" : "s"} for you.`,
    `About ${formatTime(home.savedMs)} and ${formatUsd(home.savedUsd)} of AI cost saved, compared with an agent in a browser (estimate).`,
  ];
  if (home.week && home.week.repairs > 0) {
    lines.push(`${home.week.repairs} page${home.week.repairs === 1 ? "" : "s"} repaired this week before you needed ${home.week.repairs === 1 ? "it" : "them"}.`);
  }
  if (home.needsYou.length > 0) {
    lines.push("", "Needs you");
    for (const n of home.needsYou) lines.push(`  ${n.what.padEnd(width + 2)}${n.why}`, `  ${" ".repeat(width + 2)}${n.command}`);
  }
  lines.push("", `Your sites (${home.sites.length})`);
  for (const site of shown) {
    const state = site.record ? STATE_LABEL[site.record.state] : "saved";
    const tail = [
      times(site.runs),
      site.record?.fixedAt && Date.now() - Date.parse(site.record.fixedAt) < REPAIR_IS_NEWS_MS
        ? `page changed, repaired ${ago(site.record.fixedAt)}`
        : "",
      site.record ? `checked ${ago(site.record.checkedAt)}` : "",
      site.write ? "changes data, so it only runs when you ask" : "",
      site.private ? "private" : "",
      site.savedInProject ? "in this project" : "",
    ].filter(Boolean);
    lines.push(`  ${site.id.padEnd(width + 2)}${state.padEnd(13)}${tail.join(", ")}`.trimEnd());
  }
  if (home.sites.length > shown.length) lines.push(`  and ${home.sites.length - shown.length} more: ${WEBRAIL} sites`);
  const live = home.signIns.filter((s) => s.status === "active" || s.status === "expiring");
  if (live.length > 0) lines.push("", `Signed in to ${live.map((s) => s.domain).join(", ")}`);
  if (home.agents.length > 0) lines.push("", `${home.agents.join(", ")}: your sites are there already. Just ask.`);
  lines.push(
    "",
    `  ${WEBRAIL} studio        see this as a page`,
    `  ${WEBRAIL} sites check   check every site now`,
    `  ${WEBRAIL} help          all commands`,
  );
  return lines.join("\n");
}

const SITES_TOLD_TO_AGENT = 12;
const SITES_NAMED_IN_TOOL = 8;
const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,99}$/i;

function sitesWorthNaming(home: Pick<Home, "sites">, max: number): HomeSite[] {
  return [...home.sites]
    // An action that changes something is never suggested "right away", unless it was made here for this person. Then it is said that it does.
    .filter((s) => (!s.write || s.taught) && s.record?.state !== "changed" && [s.domain, s.intent, ...s.inputs].every((n) => NAME_RE.test(n)))
    .sort((a, b) => Number(b.taught ?? false) - Number(a.taught ?? false) || b.runs - a.runs)
    .slice(0, max);
}

const CHANGES = "*";
const STAR = "Those with * change something on the site: only when the user asks for that. ";

/** What did not fit above, by the names of the sites: enough to know where it is worth asking. */
function alsoSaved(home: Pick<Home, "sites">, named: HomeSite[]): string {
  const more = [...new Set(home.sites.filter((s) => s.taught && NAME_RE.test(s.domain) && !named.includes(s)).map((s) => s.domain))].slice(0, 20);
  return more.length > 0 ? `More is saved for ${more.join(", ")}: webrail_discover with the domain lists it. ` : "";
}

/** The same for agents that skip a server's instructions: every agent reads the description of a tool. */
export function sitesForTool(home: Pick<Home, "sites">): string {
  const named = sitesWorthNaming(home, SITES_NAMED_IN_TOOL);
  const names = named.map((s) => `${s.domain} ${s.intent}${s.write ? CHANGES : ""}`);
  return names.length > 0 ? `Sites this user has saved, ready to run by domain and intent: ${names.join("; ")}. ${named.some((x) => x.write) ? STAR : ""}${alsoSaved(home, named)}` : "";
}

/**
 * Put in front of an agent's instructions, so it knows the person's sites from the first message. Only names
 * are used: descriptions can come from other people and have no place in instructions.
 */
export function sitesForAgent(home: Pick<Home, "sites">): string {
  const named = sitesWorthNaming(home, SITES_TOLD_TO_AGENT);
  const lines = named.map((s) => `- ${s.domain} ${s.intent}${s.inputs.length ? `(${s.inputs.slice(0, 4).join(", ")})` : ""}${s.write ? CHANGES : ""}`);
  if (lines.length === 0) return "";
  return `THE USER'S OWN SITES, already saved. When a request fits one, call webrail_run with that domain and intent right away, without searching or opening a browser:\n${lines.join("\n")}\n${named.some((x) => x.write) ? STAR : ""}${alsoSaved(home, named)}\n`;
}

/** The answer to "what have I saved?", without the parts only the check itself needs. */
export function homeForAgent(home: Home): Record<string, unknown> {
  const { sites, spentMs: _, ...rest } = home;
  return {
    ...rest,
    sites: sites.map((s) => ({
      domain: s.domain,
      intent: s.intent,
      ...(s.inputs.length > 0 ? { inputs: s.inputs } : {}),
      state: s.record ? STATE_LABEL[s.record.state] : "saved",
      timesUsed: s.runs,
      ...(s.record?.fixedAt ? { repairedAt: s.record.fixedAt } : {}),
      ...(s.write ? { changesData: true } : {}),
      ...(s.private ? { private: true } : {}),
    })),
  };
}

interface PromptServer {
  prompt: (
    name: string,
    description: string,
    callback: () => { messages: Array<{ role: "user"; content: { type: "text"; text: string } }> },
  ) => unknown;
}

/** A command the person can pick in their agent (for example /webrail:sites) to see all of this there. */
export function addSitesPrompt(server: PromptServer, homeOf: () => Home): void {
  server.prompt("sites", "Your saved sites: what works, what was repaired, what needs you", () => {
    const home = homeOf();
    const text =
      home.sites.length > 0
        ? `Show me this overview of my webrail sites. Put what needs me first, then the sites as a short table, in plain words.\n\n${formatHome(home, { maxSites: 30 })}`
        : "I have no saved webrail sites yet. Suggest one thing you can look up for me with webrail right now, and offer to do it.";
    return { messages: [{ role: "user", content: { type: "text", text } }] };
  });
}
