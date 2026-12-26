import crypto from "node:crypto";
import { addressNamesChange, bodyNamesChange, isStrictReadOnlyLookupPost } from "../engine/safety-policy.js";
import { z } from "zod";
import { scopeFromName } from "./address-scope.js";
import { getRegistrableDomain, isSharedHostingSuffix } from "../engine/public-suffix.js";
import { isWriteIntentName } from "../engine/safety-policy.js";
import {
  detectPlaintextSecretOrCard,
  FieldExtractRuleSchema,
  isSafeCssSelector,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  type Blueprint,
} from "../schema/blueprint.js";

/**
 * The bare shape of an action on a site that people sign in to: which address is asked, which inputs it takes and
 * where the answer has its fields. No values, no cookies, nothing a company typed.
 *
 * A company first sends only the fingerprint of that shape. The shape itself is asked for when enough independent
 * companies sent the same fingerprint, so whatever only one company has (its own address part, its own button, its
 * own field) never leaves its computer in a readable form.
 */
const NAME = /^[A-Za-z_][\w.-]{0,63}$/;
export const SignedInTemplateSchema = z
  .object({
    v: z.literal(1),
    domain: z.string().min(3).max(120),
    method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
    url: z.string().min(8).max(1_000),
    query: z.record(z.string().max(80), z.string().max(400)).optional(),
    headers: z.record(z.string().max(80), z.string().max(120)).optional(),
    body: z.string().max(12_000).optional(),
    responseType: z.enum(["json", "html", "jsonld", "nextdata"]),
    itemsPath: z.string().max(300).optional(),
    embeddedSource: z.string().max(160).optional(),
    itemSelector: z.string().max(200).refine(isSafeCssSelector).optional(),
    fields: z.record(z.string().regex(NAME), FieldExtractRuleSchema),
    required: z.array(z.string().regex(NAME)).max(20),
    inputs: z.record(z.string().regex(NAME), z.object({ type: z.enum(["string", "number", "boolean"]), required: z.boolean() }).strict()),
    writes: z.boolean(),
  })
  .strict();
export type SignedInTemplate = z.infer<typeof SignedInTemplateSchema>;

const PLACEHOLDER = /\{\{\s*([\w.-]+)\s*\}\}/g;
/** Parts of a host name that say what it is for, not whose it is. */
const COMMON_HOST = /^(?:www|app|apps|api|web|my|dashboard|console|portal|account|accounts|secure|cloud|backend|gateway|gw|rest|graphql|data|client|clients|id|auth|manage|platform|us|eu|uk|kr|jp|de|fr|v\d|www\d?)$/;
const NOT_THESE_HOSTS =
  /(?:^|\.)(?:gov|mil|bank|insurance)(?:\.|$)|\.go\.[a-z]{2}$|(?:^|[.-])(?:e?bank(?:ing)?|credit|loan|mortgage|broker|health|medic|clinic|hospital|patient|pharm|dental|insur|payroll|tax|court|police|military|government|checkout|pay|payments?)[a-z]*(?:[.-]|$)/i;
/** What sits at the start of an address on many sites. Anything else there may be a company's own name. */
const COMMON_PART =
  /^(?:api|apis|v\d+(?:\.\d+)?|rest|graphql|gql|rpc|trpc|internal|public|private|web|app|apps|ajax|json|data|_next|_api|services?|gateway|backend|client|query|search|list|index|home|dashboard|settings?|account|accounts|billing|invoices?|payments?|orders?|users?|members?|people|teams?|orgs?|organi[sz]ations?|workspaces?|projects?|repos?|repositories|issues?|tasks?|tickets?|boards?|docs?|documents?|files?|folders?|messages?|notifications?|events?|reports?|usage|keys?|tokens?|customers?|products?|items?|activity|logs?|deployments?|domains?|integrations?|webhooks?|subscriptions?|plans?|me|self|current|all|recent|latest|open|inbox)$/i;
/** After one of these comes the name of somebody's own. */
const OWNER_BEFORE = /^(?:orgs?|organi[sz]ations?|workspaces?|teams?|projects?|repos?|accounts?|tenants?|companies|company|users?|spaces?|sites?|t|w|o|u|c)$/i;
const ID = /^[0-9]+$|[0-9a-f]{8}-[0-9a-f]{4}|^[0-9a-f]{8,}$|^(?=.*\d)[\w-]{6,}$|^[\w-]{20,}$|[%=]/i;
const WORD = /^[a-z][a-z_-]{0,30}$/i;
const HEADERS = /^(?:accept|content-type|x-requested-with|graphql-[\w-]+|x-[\w-]*version|x-[\w-]*client[\w-]*|apollographql-client-name)$/i;

/** Whether a site can be one that many companies use. */
export function isSharedSoftware(domain: string): boolean {
  const host = domain.toLowerCase();
  const site = getRegistrableDomain(host);
  if (!site || scopeFromName(host) === "internal" || NOT_THESE_HOSTS.test(host)) return false;
  // "acme.example.com" is one company's own corner, and so is a page on a hosting service.
  if (isSharedHostingSuffix(site.split(".").slice(1).join(".")) || isSharedHostingSuffix(site)) return false;
  return host === site || host.slice(0, -(site.length + 1)).split(".").every((part) => COMMON_HOST.test(part));
}

interface Rewriter {
  value: (text: string, name: string, keepsWords: boolean) => string;
  inputs: SignedInTemplate["inputs"];
}

function rewriter(bp: Blueprint): Rewriter | null {
  const inputs: SignedInTemplate["inputs"] = {};
  const renamed = new Map<string, string>();
  const add = (wish: string, input: { type: "string" | "number" | "boolean"; required: boolean }): string => {
    const base = wish.replace(/[^\w]+/g, "_").replace(/^(?=\d)/, "_").slice(0, 50) || "value";
    let name = base;
    for (let n = 2; Object.hasOwn(inputs, name); n++) name = `${base}_${n}`;
    inputs[name] = input;
    return name;
  };
  return {
    inputs,
    value(text, name, keepsWords) {
      if (/\{\{/.test(text)) {
        // Which company it was recorded at shows in the name an input got there; its place does not.
        return text.replace(PLACEHOLDER, (_all, old: string) => {
          const known = renamed.get(old);
          if (known) return `{{${known}}}`;
          const was = bp.inputs[old];
          const made = add(name, { type: was?.type === "number" || was?.type === "boolean" ? was.type : "string", required: was?.required !== false });
          renamed.set(old, made);
          return `{{${made}}}`;
        });
      }
      if (text === "" || /^(?:true|false|null)$/.test(text) || (/^\d{1,4}$/.test(text) && keepsWords) || (keepsWords && WORD.test(text) && !ID.test(text))) return text;
      return `{{${add(name, { type: /^-?\d+(?:\.\d+)?$/.test(text) ? "number" : "string", required: true })}}}`;
    },
  };
}

function shapeOf(bp: Blueprint, how: { ownNames: boolean; words: boolean }): SignedInTemplate | string {
  const t1 = bp.tier1_http!;
  const make = rewriter(bp)!;
  if (!URL.canParse(t1.urlTemplate.replace(PLACEHOLDER, "x"))) return "its address has a changing host";
  const origin = new URL(t1.urlTemplate.replace(PLACEHOLDER, "x")).origin;
  if (!t1.urlTemplate.startsWith(origin)) return "its address has a changing host";
  const [rawPath = "", ...rawQuery] = t1.urlTemplate.slice(origin.length).split("?");
  const parts = rawPath.split("/");
  const path = parts.map((part, i) => {
    if (!part) return part;
    const isOwners = OWNER_BEFORE.test(parts[i - 1] ?? "") || (parts.slice(0, i).every((p) => p === "" || COMMON_PART.test(p)) && !COMMON_PART.test(part) && i <= 2);
    return /\{\{/.test(part) || ID.test(part) || (how.ownNames && isOwners && !COMMON_PART.test(part)) ? make.value(part, `path_${i}`, false) : part;
  }).join("/");

  const query: Record<string, string> = {};
  for (const [name, value] of [...new URLSearchParams(rawQuery.join("?").replace(/#.*$/, "")), ...Object.entries(t1.queryParams ?? {})]) {
    if (isSensitiveParamKey(name)) return "its address carries a key";
    query[name] = make.value(value, name, !how.words);
  }

  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(t1.headers ?? {})) {
    if (/\{\{/.test(value)) return "it sends a value of its own in a header";
    if (HEADERS.test(name) && value.length <= 120 && !isSensitiveSecretValue(value)) headers[name.toLowerCase()] = value;
  }

  let body: string | undefined;
  if (t1.bodyTemplate !== undefined) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(t1.bodyTemplate);
    } catch {
      return "its request has a form that cannot be taken apart safely";
    }
    let isKey = false;
    const walk = (node: unknown, name: string): unknown => {
      if (Array.isArray(node)) return node.slice(0, 200).map((part) => walk(part, name));
      if (node && typeof node === "object") {
        return Object.fromEntries(Object.keys(node).sort().map((key) => {
          if (isSensitiveParamKey(key)) isKey = true;
          return [key, walk((node as Record<string, unknown>)[key], key)];
        }));
      }
      if (typeof node === "number") return Number.isInteger(node) && Math.abs(node) <= 1_000 && !how.words ? node : make.value(String(node), name, false);
      if (typeof node !== "string") return node;
      // The question a page asks in GraphQL is part of the software, not of a company, and so is its number there.
      if (/^(?:operationName|sha256Hash|doc_id|docId|queryId|query_id|operationId)$/.test(name) && /^[\w-]{1,80}$/.test(node)) return node;
      if (/^\s*(?:query|mutation|fragment|subscription)\b[\s\S]*\{/.test(node)) return node.replace(/\s+/g, " ").trim();
      return make.value(node, name, !how.words);
    };
    const written = walk(parsed, "body");
    if (isKey) return "its request carries a key";
    body = JSON.stringify(written);
  }

  const parsed = SignedInTemplateSchema.safeParse({
    v: 1,
    domain: bp.domain,
    method: t1.method,
    url: `${origin}${path}`,
    ...(Object.keys(query).length > 0 ? { query } : {}),
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    ...(body !== undefined ? { body } : {}),
    responseType: t1.responseType,
    ...(t1.itemsPath !== undefined ? { itemsPath: t1.itemsPath } : {}),
    ...(t1.embeddedSource ? { embeddedSource: t1.embeddedSource } : {}),
    ...(t1.itemSelector ? { itemSelector: t1.itemSelector } : {}),
    // The name over a column can hold the word of one company, and the place says the same without it.
    fields: Object.fromEntries(Object.entries(t1.fields).map(([name, { column: _column, ...rule }]) => [name, rule])),
    required: [...bp.outputContract.requiredFields].sort(),
    inputs: make.inputs,
    writes: bp.actionKind === "write",
  });
  return parsed.success ? parsed.data : "it has parts that are not shared";
}

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") return Object.fromEntries(Object.keys(value).sort().flatMap((key) => ((value as Record<string, unknown>)[key] === undefined ? [] : [[key, canonical((value as Record<string, unknown>)[key])]])));
  return value;
}

export function fingerprintOf(template: SignedInTemplate): string {
  return crypto.createHash("sha256").update(`webrail-signed-in-1\n${JSON.stringify(canonical(template))}`).digest("base64url");
}

/** What speaks against giving a shape to others. Asked on the person's computer and again on the server. */
export function templateProblem(template: SignedInTemplate): string | null {
  if (!isSharedSoftware(template.domain)) return "this address belongs to one company, or to a kind of site that is never shared";
  const site = getRegistrableDomain(template.domain);
  const host = new URL(template.url.replace(PLACEHOLDER, "x")).hostname;
  if (!template.url.startsWith("https://")) return "it is not sent encrypted";
  if (getRegistrableDomain(host) !== site || !isSharedSoftware(host)) return "it is sent to another site";
  const text = JSON.stringify(template);
  if (/[\w.+-]+@[\w-]+\.[a-z]{2,}/i.test(text)) return "it has an email address in it";
  if (detectPlaintextSecretOrCard(text) !== null) return "it has a password, key or card number in it";
  for (const literal of text.replace(PLACEHOLDER, " ").split(/["'\s,;:(){}[\]<>/?&=|]+/)) {
    if (/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}/i.test(literal) || /^\+?\d[\d-]{8,}$/.test(literal) || (literal.length >= 24 && /\d/.test(literal) && /[a-z]/i.test(literal) && isSensitiveSecretValue(literal))) return "it has a value of somebody in it";
  }
  const used = new Set([...text.matchAll(PLACEHOLDER)].map((m) => m[1]!));
  if ([...used].some((name) => !Object.hasOwn(template.inputs, name)) || Object.keys(template.inputs).some((name) => !used.has(name))) return "its inputs do not fit its request";
  // With every part of the address open, it could be used to ask for anything there.
  if (ownParts(template.url).length === 0 && !/"query":"\s*(?:query|mutation)\s/.test(template.body ?? "")) return "nothing is left of its address";
  if (!template.writes && mayChange(template.method, template.url, template.body, template.query)) return "it may change something, although it says that it only reads";
  return null;
}

/** The words of an address that say what is asked for. */
const ownParts = (url: string): string[] =>
  new URL(url.replace(PLACEHOLDER, "x-")).pathname.split("/").filter((part) => part && !part.includes("x-") && !/^(?:api|v\d+(?:\.\d+)?|rest|graphql|gql|internal|web|app|json|index|workspaces?|orgs?|organi[sz]ations?|teams?)$/i.test(part));

/** An address, its parameters or a body that names a change: `?action=delete_all`. */
function isEffectiveChange(url: string, query: Record<string, string>, body: string | undefined): boolean {
  const full = new URL(url.replace(PLACEHOLDER, "x"));
  for (const [name, value] of Object.entries(query)) full.searchParams.set(name, value.replace(PLACEHOLDER, "x"));
  return addressNamesChange(full.href, "GET") || (body !== undefined && bodyNamesChange(body));
}

/** A POST counts as reading only when it asks a question in GraphQL and nothing else, or asks a search. */
const mayChange = (method: string, url: string, body: string | undefined, query: Record<string, string> = {}): boolean =>
  (method !== "GET" && method !== "POST") ||
  /\bmutation\b/i.test(body ?? "") ||
  (method === "POST" && !/"query":"\s*(?:query\b|\{)/.test(body ?? "") && !isStrictReadOnlyLookupPost({ method, url: url.replace(PLACEHOLDER, "x"), bodyTemplate: body })) ||
  isEffectiveChange(url, query, body) ||
  /log-?out|sign-?out|delete|destroy|remove|revoke|unsubscribe|cancel|disable|deactivate|transfer|invite|archive|approve|reject|send/i.test(new URL(url.replace(PLACEHOLDER, "x")).pathname);

export type SignedInShapes = { ok: true; shapes: Array<{ template: SignedInTemplate; fingerprint: string }> } | { ok: false; reason: string };

/**
 * The shapes of one action, from the most exact to the most general. Whether a word in an address is the software's
 * or a company's own cannot be seen from one company; which of these shapes other companies have too shows it.
 */
export function shapesOf(bp: Blueprint): SignedInShapes {
  const t1 = bp.tier1_http;
  if (!t1) return { ok: false, reason: "it works only in a browser" };
  if (bp.visibility !== "private" && !bp.sessionRequired) return { ok: false, reason: "it needs no sign-in, so it is shared in the usual way" };
  if (t1.preFlight?.length || t1.vaultBindings?.length || t1.responseType === "binary") return { ok: false, reason: "it needs a key or a step of its own before it" };
  // Said of the address as it is: in a more general shape the word would be gone, and what it does would not.
  if (bp.actionKind !== "write" && URL.canParse(t1.urlTemplate.replace(PLACEHOLDER, "x")) && mayChange(t1.method, t1.urlTemplate, t1.bodyTemplate, t1.queryParams)) return { ok: false, reason: "it may change something, although it says that it only reads" };
  const shapes = new Map<string, SignedInTemplate>();
  let reason = "";
  for (const how of [{ ownNames: false, words: false }, { ownNames: true, words: false }, { ownNames: true, words: true }]) {
    const template = shapeOf(bp, how);
    const problem = typeof template === "string" ? template : templateProblem(template);
    if (problem) reason ||= problem;
    else shapes.set(fingerprintOf(template as SignedInTemplate), template as SignedInTemplate);
  }
  return shapes.size > 0 ? { ok: true, shapes: [...shapes].map(([fingerprint, template]) => ({ template, fingerprint })) } : { ok: false, reason };
}

/** What people call it, made from the request alone: a name somebody typed could say more than they meant to. */
export function nameOf(template: SignedInTemplate): string {
  const operation = /"operationName":"([A-Za-z][\w]{1,60})"/.exec(template.body ?? "")?.[1] ?? /"query":"\s*(?:query|mutation)\s+([A-Za-z]\w{1,60})/.exec(template.body ?? "")?.[1];
  const snake = (text: string) => text.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
  const thing = snake(operation ?? ownParts(template.url).at(-1) ?? template.domain.split(".").at(-2) ?? "items").slice(0, 60);
  if (/^(?:list|get|search|find|create|update|delete|add|remove|send)_/.test(thing)) return thing;
  const verb = template.writes ? ({ POST: "create", PUT: "update", PATCH: "update", DELETE: "delete" } as Record<string, string>)[template.method] ?? "create" : template.itemsPath || template.itemSelector ? "list" : "get";
  return `${verb}_${thing}`;
}

/** The action for somebody else: kept on their computer, and used with their own sign-in. */
export function actionFrom(template: SignedInTemplate): Blueprint {
  const name = nameOf(template);
  return sanitizeBlueprint({
    id: `${template.domain}/${name}`,
    domain: template.domain,
    intent: name,
    actionKind: template.writes || isWriteIntentName(name) ? "write" : "read",
    visibility: "private",
    sessionRequired: true,
    description: `${name.replace(/_/g, " ")} on ${template.domain}, with your own sign-in. The same request works at several independent companies.`,
    version: 1,
    updatedAt: new Date().toISOString(),
    source: "learned",
    catalogTrust: "confirmed",
    inputs: Object.fromEntries(Object.entries(template.inputs).map(([input, { type, required }]) => [input, { type, required, description: /^path_/.test(input) ? "Part of the address, for example the name of your workspace. It stands in the address bar when you open the page yourself." : "" }])),
    tier1_http: {
      method: template.method,
      urlTemplate: template.url,
      ...(template.query ? { queryParams: template.query } : {}),
      ...(template.headers ? { headers: template.headers } : {}),
      ...(template.body !== undefined ? { bodyTemplate: template.body } : {}),
      impersonate: "chrome",
      responseType: template.responseType,
      ...(template.itemsPath !== undefined ? { itemsPath: template.itemsPath } : {}),
      ...(template.embeddedSource ? { embeddedSource: template.embeddedSource } : {}),
      ...(template.itemSelector ? { itemSelector: template.itemSelector } : {}),
      fields: template.fields,
    },
    outputContract: { minItems: 1, requiredFields: template.required, minFieldCoverage: 0.7 },
  });
}
