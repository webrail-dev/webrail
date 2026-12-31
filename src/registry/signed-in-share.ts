import fs from "node:fs";
import path from "node:path";
import { getUserConfigPath, isOfflineEnv, isShareDisabledEnv, normalizeRegistryOrigin, resolveRuntimeConnection } from "../config/user-config.js";
import type { Blueprint } from "../schema/blueprint.js";
import { isPublicAddress } from "./address-scope.js";
import { actionFrom, fingerprintOf, isSharedSoftware, nameOf, shapesOf, SignedInTemplateSchema, templateProblem } from "./signed-in-template.js";
import { normalizeDomain, type BlueprintRegistry } from "./store.js";

/**
 * The person's side of sharing actions on sites they sign in to. Nothing is offered until they turned it on with
 * `webrail account share-signed-in on`. Then a run that worked sends up to three fingerprints; the shape behind one
 * follows only when the server says that enough other companies have the same one.
 */
const OFFER_AGAIN_MS = 20 * 24 * 60 * 60_000;
const LOOK_AGAIN_MS = 24 * 60 * 60_000;
const MAX_REMEMBERED = 1_000;

const memoryFile = () => path.join(path.dirname(getUserConfigPath()), "signed-in-sharing.json");
function remembered(): Record<string, number> {
  try {
    const all = JSON.parse(fs.readFileSync(memoryFile(), "utf8")) as Record<string, number>;
    return all && typeof all === "object" && !Array.isArray(all) ? all : {};
  } catch {
    return {};
  }
}
/** False when this was done not long ago. */
function isTime(what: string, every: number): boolean {
  const all = remembered();
  if (Date.now() - (all[what] ?? 0) < every) return false;
  const kept = Object.entries({ ...all, [what]: Date.now() }).sort((a, b) => b[1] - a[1]).slice(0, MAX_REMEMBERED);
  try {
    fs.mkdirSync(path.dirname(memoryFile()), { recursive: true, mode: 0o700 });
    fs.writeFileSync(memoryFile(), JSON.stringify(Object.fromEntries(kept)), { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

/** The account that agreed, or undefined while this is off or another server is in use. */
export function sharingTarget(): { registry: string; orgId: string; apiKey: string } | undefined {
  if (isOfflineEnv() || isShareDisabledEnv()) return undefined;
  const { config, registryUrl, apiKey, autoProvisioned } = resolveRuntimeConnection();
  const agreed = config.shareSignedIn;
  if (!agreed || !registryUrl || !apiKey || autoProvisioned) return undefined;
  return normalizeRegistryOrigin(registryUrl) === agreed.registry ? { registry: agreed.registry, orgId: agreed.orgId, apiKey } : undefined;
}

async function send(target: { registry: string; apiKey: string }, where: string, body: object): Promise<Record<string, unknown> | null> {
  const res = await fetch(`${target.registry}${where}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-webrail-key": target.apiKey },
    redirect: "error",
    signal: AbortSignal.timeout(4_000),
    body: JSON.stringify(body),
  });
  const answer = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  return res.ok ? answer : null;
}

/** Called after a signed-in action worked. Never throws, and the run does not wait for it. */
export async function offerShape(bp: Blueprint): Promise<void> {
  try {
    const target = sharingTarget();
    if (!target || (bp.visibility !== "private" && !bp.sessionRequired) || bp.catalogTrust || !isSharedSoftware(bp.domain)) return;
    const found = shapesOf(bp);
    if (!found.ok || !isTime(`offer:${found.shapes[0]!.fingerprint}`, OFFER_AGAIN_MS) || !(await isPublicAddress(bp.domain))) return;
    const answer = await send(target, "/v1/signed-in/seen", { fingerprints: found.shapes.map((s) => s.fingerprint) });
    const wanted = found.shapes.find((s) => s.fingerprint === answer?.wanted);
    if (wanted) await send(target, "/v1/signed-in/templates", { template: wanted.template });
  } catch {
    // Somebody else will offer it.
  }
}

/**
 * Fetches what other companies have in common for a site the person has just signed in to, for somebody who takes part
 * in that. For everybody else it stays unsaid where they sign in. Every action is checked here again, and never
 * replaces one the person already has.
 */
export async function bringSignedInActions(site: string, registry: Pick<BlueprintRegistry, "get" | "save">, opts: { again?: boolean } = {}): Promise<string[]> {
  try {
    const domain = normalizeDomain(site);
    const { registryUrl, apiKey } = resolveRuntimeConnection();
    if (!sharingTarget() || !registryUrl || !isSharedSoftware(domain) || !(await isPublicAddress(domain))) return [];
    if (!opts.again && !isTime(`look:${domain}`, LOOK_AGAIN_MS)) return [];
    const res = await fetch(`${normalizeRegistryOrigin(registryUrl)}/v1/signed-in/templates?domain=${encodeURIComponent(domain)}`, {
      headers: apiKey ? { "x-webrail-key": apiKey } : {},
      redirect: "error",
      signal: AbortSignal.timeout(4_000),
    });
    const answer = res.ok ? ((await res.json()) as { templates?: unknown }) : null;
    const added: string[] = [];
    for (const entry of Array.isArray(answer?.templates) ? answer.templates.slice(0, 100) : []) {
      const parsed = SignedInTemplateSchema.safeParse((entry as { template?: unknown } | null)?.template);
      if (!parsed.success || parsed.data.domain !== domain || templateProblem(parsed.data) || registry.get(domain, nameOf(parsed.data))) continue;
      registry.save(actionFrom(parsed.data));
      added.push(nameOf(parsed.data));
    }
    return added;
  } catch {
    return [];
  }
}

/** Exactly what would leave this computer for one action. */
export function previewShape(bp: Blueprint): { shared: false; reason: string } | { shared: true; fingerprints: string[]; shape: object } {
  if (bp.catalogTrust) return { shared: false, reason: "it came from other companies in the first place" };
  const found = shapesOf(bp);
  return found.ok ? { shared: true, fingerprints: found.shapes.map((s) => fingerprintOf(s.template)), shape: found.shapes.at(-1)!.template } : { shared: false, reason: found.reason };
}
