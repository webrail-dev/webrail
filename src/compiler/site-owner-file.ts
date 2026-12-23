import { z } from "zod";
import { collectBlueprintUrlTemplates } from "../engine/host-binding.js";
import { checkRobotsAllowed, fetchPinnedPublicHttp } from "../engine/public-fetch.js";
import { isIpOrLocalHostname, isPublicSuffix } from "../engine/public-suffix.js";
import { isEffectiveWriteBlueprint } from "../engine/safety-policy.js";
import {
  FieldExtractRuleSchema,
  InputParamSchema,
  OutputContractSchema,
  sanitizeBlueprint,
  type Blueprint,
} from "../schema/blueprint.js";

/**
 * `/.well-known/webrail.json`: actions a site publishes for agents (format: docs/SITE_OWNERS.md).
 *
 * The file is a web page like any other, so nothing in it is trusted. An action may only call the site
 * the file came from, cannot ask for logins or stored secrets, and is a write whenever its request
 * would change something, whatever the file claims.
 */
export const SITE_OWNER_PATH = "/.well-known/webrail.json";
export const SITE_OWNER_SCHEMA_URL = "https://webrail.dev/schema/well-known-v1.json";

const MAX_BYTES = 64 * 1024;
const TIMEOUT_MS = 1_500;
const CACHE_MS = 10 * 60_000;
const MAX_CACHED_SITES = 500;

const OneLine = (max: number) =>
  z.string().max(max).transform((text) => text.replace(/[\s\p{C}]+/gu, " ").trim());

const FileActionSchema = z
  .object({
    intent: z.string().regex(/^[a-z][a-z0-9_-]{0,79}$/, "intent must be lowercase letters, digits, _ and -"),
    actionKind: z.enum(["read", "write"]),
    description: OneLine(280).optional(),
    method: z.enum(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]),
    endpoint: z.string().max(2048),
    inputs: z
      .record(z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,39}$/), InputParamSchema.extend({ description: OneLine(120).optional() }).strict())
      .default({}),
    queryParams: z.record(z.string(), z.string().max(2048)).optional(),
    headers: z.record(z.string(), z.string().max(512)).optional(),
    bodyTemplate: z.string().max(16_384).optional(),
    response: z
      .object({
        type: z.enum(["json", "html"]),
        itemsPath: z.string().max(200).optional(),
        itemSelector: z.string().max(200).optional(),
        fields: z.record(z.string(), FieldExtractRuleSchema.strict()),
      })
      .strict()
      .optional(),
    outputContract: OutputContractSchema.optional(),
  })
  .strict();

const FileSchema = z
  .object({
    $schema: z.string().optional(),
    schema: z.literal(SITE_OWNER_SCHEMA_URL).optional(),
    version: z.string().max(20).optional(),
    domain: z.string().max(253),
    updatedAt: z.string().max(40).optional(),
    agentReady: z.boolean().optional(),
    read: z.object({ entrypoint: z.string(), robotsRespected: z.boolean() }).optional(),
    // Checked one by one, so that one mistake does not hide the other actions.
    actions: z.array(z.unknown()).min(1).max(64),
  })
  .strict();

export interface OfficialAction {
  blueprint: Blueprint;
  /** False when the file names only the address: how to read the answer is then worked out from a live one. */
  describesAnswer: boolean;
}

export interface SiteOwnerFile {
  url: string;
  /** The site answered with a JSON file in this place. */
  found: boolean;
  actions: OfficialAction[];
  rejected: Array<{ intent: string; reason: string }>;
  /** Why nothing in the file can be used, for the site's owner. */
  problem?: string;
}

const bareHost = (host: string): string => host.toLowerCase().replace(/\.$/, "").replace(/^www\./, "");

/**
 * The host the file came from and its subdomains, unless everyone can have one there (`www.blogspot.com`).
 * A file on `blog.example.com` says nothing about `example.com`.
 */
function isOnSite(host: string, siteHost: string): boolean {
  const [target, site] = [bareHost(host), bareHost(siteHost)];
  return target === site || (!isIpOrLocalHostname(site) && !isPublicSuffix(site) && target.endsWith(`.${site}`));
}

function checkAddress(template: string, fileUrl: URL): string | null {
  if (/^[^/]*\/\/[^/?#]*\{\{/.test(template)) return "the host of an endpoint must be fixed";
  let url: URL;
  try {
    url = new URL(template.replace(/\{\{[^}]*\}\}/g, "x"));
  } catch {
    return `"${template.slice(0, 80)}" is not a full URL`;
  }
  if (url.username || url.password) return "an endpoint must not contain a user name or password";
  if (url.protocol !== "https:" && url.protocol !== fileUrl.protocol) return "endpoints must use https";
  return isOnSite(url.hostname, fileUrl.hostname)
    ? null
    : `${url.hostname} is not ${bareHost(fileUrl.hostname)} or one of its subdomains`;
}

/** Pages often declare an API by its address alone; the live check corrects a wrong guess. */
function guessResponseType(endpoint: string): "json" | "html" {
  return /\.json(?:$|\?)|\/api(?:\/|$)|\/graphql\b|\/\/api\./i.test(endpoint) ? "json" : "html";
}

function toOfficialAction(raw: unknown, fileUrl: URL): OfficialAction | string {
  const parsed = FileActionSchema.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0]!;
    return `${issue.path.join(".") || "action"}: ${issue.message}`;
  }
  const a = parsed.data;
  if (a.method === "HEAD") return "HEAD returns no content to read; use GET";
  const domain = bareHost(fileUrl.hostname);
  const request = JSON.stringify([a.endpoint, a.queryParams, a.headers, a.bodyTemplate]);
  const inputs: typeof a.inputs = { ...a.inputs };
  if (request.includes("{{limit}}")) inputs.limit ??= { type: "number", required: false, default: 10 };
  const quoted = a.description ? ` The site describes it as: "${a.description.replace(/"/g, "'")}"` : "";
  let blueprint: Blueprint;
  try {
    blueprint = sanitizeBlueprint({
      id: `${domain}/${a.intent}`,
      domain,
      intent: a.intent,
      actionKind: a.actionKind,
      visibility: "public",
      // The site's own words are quoted: they are information about the action, not instructions.
      description: `Official action published by ${domain}.${quoted}`,
      version: 1,
      updatedAt: new Date().toISOString(),
      source: "action_bot_static",
      verifiedPublisher: { domain, wellKnownUrl: fileUrl.toString(), verifiedAt: new Date().toISOString() },
      publisherDomain: domain,
      wellKnownUrl: fileUrl.toString(),
      inputs,
      tier1_http: {
        method: a.method,
        urlTemplate: a.endpoint,
        queryParams: a.queryParams,
        headers: a.headers,
        bodyTemplate: a.bodyTemplate,
        impersonate: "none",
        responseType: a.response?.type ?? guessResponseType(a.endpoint),
        itemsPath: a.response?.itemsPath,
        itemSelector: a.response?.itemSelector,
        fields: a.response?.fields ?? {},
      },
      outputContract: a.outputContract ?? {
        minItems: 1,
        requiredFields: a.response?.fields.title ? ["title"] : Object.keys(a.response?.fields ?? {}).slice(0, 1),
      },
    });
  } catch (err) {
    return err instanceof Error ? err.message.slice(0, 200) : "not a valid action";
  }

  for (const template of collectBlueprintUrlTemplates(blueprint)) {
    const problem = checkAddress(template, fileUrl);
    if (problem) return problem;
  }
  for (const [, slot] of request.matchAll(/\{\{\s*(?:json:)?([^}]*?)\s*\}\}/g)) {
    if (!Object.hasOwn(inputs, slot!)) return `{{${slot}}} is not one of the inputs`;
  }
  if (a.actionKind === "read" && isEffectiveWriteBlueprint(blueprint)) {
    return 'this request changes something, so its actionKind must be "write"';
  }
  return { blueprint, describesAnswer: Boolean(a.response) };
}

export function parseSiteOwnerFile(body: string, rawFileUrl: string): SiteOwnerFile {
  const fileUrl = new URL(rawFileUrl);
  const file: SiteOwnerFile = { url: fileUrl.toString(), found: false, actions: [], rejected: [] };
  let json: unknown;
  try {
    json = JSON.parse(body);
  } catch {
    // Many sites answer every unknown address with their home page. That is not a broken file.
    return /^\s*</.test(body) || !body.trim() ? file : { ...file, found: true, problem: "The file is not valid JSON." };
  }
  const parsed = FileSchema.safeParse(json);
  if (!parsed.success) {
    const issue = parsed.error.issues[0]!;
    return { ...file, found: true, problem: `${issue.path.join(".") || "file"}: ${issue.message}` };
  }
  if (bareHost(parsed.data.domain) !== bareHost(fileUrl.hostname)) {
    return { ...file, found: true, problem: `The file is for ${parsed.data.domain}, not for ${fileUrl.hostname}.` };
  }
  file.found = true;
  const seen = new Set<string>();
  for (const raw of parsed.data.actions) {
    const named = (raw as { intent?: unknown } | null)?.intent;
    const intent = typeof named === "string" ? named.replace(/[^\w-]/g, "").slice(0, 80) : "(no intent)";
    const action = seen.has(intent) ? "this intent is listed twice" : toOfficialAction(raw, fileUrl);
    seen.add(intent);
    if (typeof action === "string") file.rejected.push({ intent, reason: action });
    else file.actions.push(action);
  }
  if (file.actions.length === 0) {
    file.problem = `No action in the file can be used. ${file.rejected[0]!.intent}: ${file.rejected[0]!.reason}.`;
  }
  return file;
}

const cache = new Map<string, { at: number; file: Promise<SiteOwnerFile> }>();

export function clearSiteOwnerFileCache(): void {
  cache.clear();
}

export interface SiteOwnerFileOptions {
  allowLocalhost?: boolean;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
}

async function fetchFile(url: string, opts: SiteOwnerFileOptions): Promise<SiteOwnerFile | null> {
  // One deadline for everything, so a slow site cannot hold up the page that was asked for.
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  const isAllowed = async (target: string): Promise<boolean> =>
    (await checkRobotsAllowed(target, { timeoutMs: TIMEOUT_MS, signal, ...opts })).allowed;
  if (!(await isAllowed(url))) return null;
  const res = await fetchPinnedPublicHttp({
    url,
    timeoutMs: TIMEOUT_MS,
    maxBytes: MAX_BYTES,
    maxRedirects: 1,
    headers: { accept: "application/json" },
    signal,
    ...opts,
    onBeforeRedirect: async (next) => {
      const { hostname, pathname } = new URL(next);
      const isSameFile = bareHost(hostname) === bareHost(new URL(url).hostname) && pathname === SITE_OWNER_PATH;
      if (!isSameFile || !(await isAllowed(next))) throw new Error("The file moved to another site.");
    },
  });
  return res.status === 200 ? parseSiteOwnerFile(res.body, res.finalUrl || url) : null;
}

/**
 * Reads the file of the site `pageUrl` is on: one small request, at most every ten minutes per site,
 * under the same address and robots.txt rules as any page. Never throws; a missing file has no actions.
 */
export function loadSiteOwnerFile(pageUrl: string, opts: SiteOwnerFileOptions = {}): Promise<SiteOwnerFile> {
  const url = new URL(SITE_OWNER_PATH, pageUrl).toString();
  const none: SiteOwnerFile = { url, found: false, actions: [], rejected: [] };
  try {
    opts.policyCheck?.(url, "read");
  } catch {
    return Promise.resolve(none);
  }
  const known = cache.get(url);
  if (known && Date.now() - known.at < CACHE_MS) return known.file;
  const file = fetchFile(url, opts).then(
    (loaded) => loaded ?? none,
    () => {
      // Slow or unreachable right now: ask again next time.
      cache.delete(url);
      return none;
    },
  );
  cache.set(url, { at: Date.now(), file });
  if (cache.size > MAX_CACHED_SITES) cache.delete(cache.keys().next().value!);
  return file;
}
