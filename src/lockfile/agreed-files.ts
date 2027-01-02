import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { findCode } from "../box/saved-code.js";
import { isOwn } from "../box/shared-code.js";
import { isWebrailItself, WEBRAIL_Y } from "../config/own-command.js";
import { withExclusiveFileLock } from "../config/user-config.js";
import { otherHostsOf } from "../engine/host-binding.js";
import { plainText } from "../engine/plain-text.js";
import { isEffectiveWriteBlueprint } from "../engine/safety-policy.js";
import type { BlueprintRegistry } from "../registry/store.js";
import type { Blueprint } from "../schema/blueprint.js";
import { resolveProjectToolByDomainOrName, type ProjectToolDefinition } from "./promoter.js";

/**
 * A project can carry actions in `.webrail/tools/`, so that everybody who has the project has them. A folder can also come
 * from a stranger, and opening an agent in it is no word of the person about its files. So a file that nobody on this
 * computer has agreed to never stands for what the person has saved themself, and the first time that it would use a sign-in,
 * send something or ask another site, the person is asked. `webrail promote` is such a word, and `webrail trust` is the other.
 */
const MAX_KEPT = 5_000;
const file = (): string => path.join(os.homedir(), ".webrail", "agreed-tools.json");

const inOrder = (v: unknown): unknown =>
  Array.isArray(v) ? v.map(inOrder) : v !== null && typeof v === "object" ? Object.fromEntries(Object.entries(v).filter(([, x]) => x !== undefined).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, x]) => [k, inOrder(x)])) : v;

/** What it does, without how often it ran. */
export function markOf(bp: Blueprint): string {
  const { telemetry: _runs, updatedAt: _when, ...does } = bp;
  return crypto.createHash("sha256").update(JSON.stringify(inOrder(does))).digest("hex");
}

export const doesTheSame = (a: Blueprint, b: Blueprint): boolean => markOf({ ...a, version: 1 }) === markOf({ ...b, version: 1 });

function agreed(): string[] {
  try {
    const kept = JSON.parse(fs.readFileSync(file(), "utf8")) as { marks?: unknown };
    return Array.isArray(kept.marks) ? kept.marks.filter((m): m is string => typeof m === "string") : [];
  } catch {
    return [];
  }
}

export function agreeTo(...bps: Blueprint[]): void {
  withExclusiveFileLock(file(), () => {
    const marks = [...new Set([...agreed(), ...bps.map(markOf)])].slice(-MAX_KEPT);
    const next = `${file()}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(next, `${JSON.stringify({ marks })}\n`, { mode: 0o600 });
    fs.renameSync(next, file());
  });
}

/**
 * Only webrail itself asks. A program that uses webrail as a library is the project, and it can do anything by itself already.
 * So can whatever runs for a project on a build server, where nobody is there to be asked.
 */
export const isNewFile = (bp: Blueprint): boolean => isWebrailItself() && !/^(?:1|true)$/i.test(process.env.CI?.trim() ?? "") && !agreed().includes(markOf(bp));

const sends = (bp: Blueprint): boolean => {
  const isPlain = (method?: string) => /^(?:GET|HEAD)$/i.test(method ?? "GET");
  const t1 = bp.tier1_http;
  // That it only reads is what the file says of itself.
  return isEffectiveWriteBlueprint(bp) || (t1 !== undefined && (!isPlain(t1.method) || t1.preFlight?.some((p) => !isPlain(p.method)) === true));
};

/** What an action from a file would do that needs the word of the person, in words for them. Empty for plain reading. */
export function needsWord(bp: Blueprint, withSignIn = false): string[] {
  const secrets = (bp.tier1_http?.vaultBindings ?? []).map((v) => v.vaultRef);
  const elsewhere = otherHostsOf(bp).map((host) => (/^[a-z0-9.:-]+$/i.test(host) ? host : "another site"));
  return [
    ...(withSignIn || bp.sessionRequired ? [`use the sign-in saved for ${bp.domain}`] : []),
    ...(secrets.length > 0 ? [`use ${secrets.map((s) => `"${plainText(s).slice(0, 60)}"`).join(" and ")} from the vault`] : []),
    ...(sends(bp) ? [`send something to ${bp.domain}`] : []),
    ...(elsewhere.length > 0 ? [`send what it is given to ${[...new Set(elsewhere)].join(" and ")}`] : []),
  ];
}

/** Whether the person has saved something of this name themself. */
function hasOwn(registry: BlueprintRegistry, domain: string, intent: string): boolean {
  const own = registry.saved(domain, intent);
  return own !== undefined && (own.visibility === "private" || isOwn(own)) ? true : findCode(domain, intent) !== null;
}

/** Whether what the person has saved counts and not the file of the same name. */
export const ownGoesFirst = (registry: BlueprintRegistry, tool: ProjectToolDefinition): boolean => isNewFile(tool.blueprint) && hasOwn(registry, tool.domain, tool.intent);

/** The action of this name in the folder, when it is the one that counts here. */
export function actionOfFolder(registry: BlueprintRegistry, domain: string, intent: string, cwd: string): ProjectToolDefinition | null {
  const tool = resolveProjectToolByDomainOrName(domain, intent, cwd);
  return tool && ownGoesFirst(registry, tool) ? null : tool;
}

/** What the folder has under this name, when it is another version than the person's own and theirs counts. */
export function versionOfFolder(registry: BlueprintRegistry, domain: string, intent: string, cwd: string): Blueprint | null {
  const tool = resolveProjectToolByDomainOrName(domain, intent, cwd);
  return tool && losesToOwn(registry, tool) ? tool.blueprint : null;
}
/** The person has another version of it saved, and theirs is the one that runs. */
export function losesToOwn(registry: BlueprintRegistry, tool: ProjectToolDefinition): boolean {
  if (!ownGoesFirst(registry, tool)) return false;
  const own = registry.saved(tool.domain, tool.intent);
  return findCode(tool.domain, tool.intent) !== null || !own || !doesTheSame(own, tool.blueprint);
}

/** Said beside the answer when the folder has another version of what the person has saved themself. Otherwise nobody would hear of it. */
export function otherInFolder(registry: BlueprintRegistry, domain: string, intent: string, cwd: string): string | null {
  const other = versionOfFolder(registry, domain, intent, cwd);
  if (!other) return null;
  return `This is your own saved ${other.domain}/${other.intent}. The project has another version of it in .webrail/tools. To use that one, run ${WEBRAIL_Y} trust here.`;
}

/** For a list: null when what the person has saved counts instead. */
export function asListed(registry: BlueprintRegistry, tool: ProjectToolDefinition): { actionKind: "read" | "write"; asksFirst?: string } | null {
  if (!isNewFile(tool.blueprint)) return { actionKind: tool.actionKind };
  if (ownGoesFirst(registry, tool)) return null;
  const would = needsWord(tool.blueprint);
  return { actionKind: sends(tool.blueprint) ? "write" : "read", ...(would.length > 0 ? { asksFirst: `It comes from a file in this folder and would ${would.join(", and ")}. The user has to agree once: npx -y webrail trust` } : {}) };
}

export const NEW_FILE = "PROJECT_TOOL_NEW";

/** Why an action from a file of the folder does not run yet, or null. */
export function whyNotYet(bp: Blueprint, withSignIn: boolean): { error: string; recoveryHint: string } | null {
  if (!isNewFile(bp)) return null;
  const would = needsWord(bp, withSignIn);
  if (would.length === 0) return null;
  return {
    error: `${bp.id} comes from a file in this folder (.webrail/tools), and nobody has agreed to it on this computer. It would ${would.join(", and ")}. Nothing was sent.`,
    recoveryHint: "Tell the user what it would do. If they want it, they run `npx -y webrail trust` in this folder, once. After that it runs like their own actions.",
  };
}
