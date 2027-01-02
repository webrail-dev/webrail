import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { WEBRAIL } from "../config/own-command.js";
import { withExclusiveFileLock } from "../config/user-config.js";
import {
  resolveParams,
  verifyOutput,
  type ExtractedItem,
  type ParamsMap,
} from "../engine/extractor.js";
import {
  SAFE_TRACE_ID_RE,
  listFlightTraces,
  loadFlightTrace,
  saveFlightTrace,
  verifyFlightTraceIntegrity,
  type FlightTracePromoteMetadata,
  type FlightTraceRecord,
} from "../engine/flight-recorder.js";
import { sanitizeHandoffUrl } from "../engine/handoff-store.js";
import { assertSafePublicUrlSync } from "../engine/public-fetch.js";
import type { RemoteSyncHooks } from "../engine/runner.js";
import {
  isEffectiveWriteBlueprint,
  normalizeBlueprintProvidedParams,
} from "../engine/safety-policy.js";
import {
  VcrFixtureStore,
  isNumericPaymentCard,
  isSensitiveSecretValueStrict,
} from "../engine/vcr.js";
import {
  assertPathWithinRoot,
  evaluatePolicy,
  loadPolicy,
} from "../policy/policy-engine.js";
import {
  shareBlueprintPublic,
  type ShareBlueprintPublicOptions,
  type ShareBlueprintPublicResult,
} from "../registry/remote-client.js";
import { normalizeDomain, type BlueprintRegistry } from "../registry/store.js";
import { agreeTo, doesTheSame } from "./agreed-files.js";
import {
  BlueprintSchema,
  FORBIDDEN_HEADERS,
  InputParamSchema,
  OutputContractSchema,
  detectPlaintextSecretOrCard,
  isPaymentCardText,
  isPaymentPciParamKey,
  isSensitiveParamKey,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  scrubBlueprintPaymentPci,
  type Blueprint,
} from "../schema/blueprint.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import {
  computeContractHash,
  generateGithubActionsWorkflow,
  generateLockfile,
  parseLockfileStrict,
  writeCodegenTypes,
  type LockedActionEntry,
  type WebRailLockfile,
} from "./lock-and-codegen.js";
import {
  buildDomainNamespaceMap,
  buildIntentMethodMap,
  domainToNamespace,
  intentToMethod,
} from "./typed-client.js";

export const SAFE_TOOL_SLUG_RE = /^[a-z][a-z0-9_-]{1,63}$/;
export const SAFE_INTENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/;
export const MAX_PINNED_MCP_TOOLS = 5;

export const ProjectToolSchema = z
  .object({
    version: z.literal(1),
    slug: z.string().regex(SAFE_TOOL_SLUG_RE),
    name: z.string().min(1).max(200),
    description: z.string().min(1).max(500),
    pinned: z.boolean().default(false),
    promotedAt: z.string(),
    updatedAt: z.string().optional(),
    sourceTraceId: z.string().regex(SAFE_TRACE_ID_RE).optional(),
    promotedFromTraceId: z.string().regex(SAFE_TRACE_ID_RE).optional(),
    blueprintId: z.string().min(3).max(200),
    domain: z.string().min(1).max(253),
    intent: z.string().regex(SAFE_INTENT_RE),
    actionKind: z.enum(["read", "write"]),
    visibility: z.enum(["public", "private"]),
    inputs: z.record(z.string(), InputParamSchema),
    outputContract: OutputContractSchema.optional(),
    blueprint: BlueprintSchema,
    sdkSnippet: z.string().max(1200).optional(),
  })
  .strict()
  // Who reads the list goes by the names outside, and what runs is the action inside. They are the same, or it is no tool.
  .refine((t) => normalizeDomain(t.domain) === normalizeDomain(t.blueprint.domain) && t.intent === t.blueprint.intent && t.blueprintId === t.blueprint.id, { message: "The names of the file are not those of its action." });

export type ProjectToolDefinition = z.infer<typeof ProjectToolSchema>;

/** Actions that were read from a file of a folder. Wherever they are handed on to, it stays known where they come from. */
const fromFolder = new WeakSet<Blueprint>();
const ofFolder = (tool: ProjectToolDefinition): ProjectToolDefinition => (fromFolder.add(tool.blueprint), tool);
export const isFromFolder = (bp: Blueprint): boolean => fromFolder.has(bp);

export interface ProjectToolSummary {
  slug: string;
  name: string;
  description: string;
  pinned: boolean;
  domain: string;
  intent: string;
  blueprintId: string;
  actionKind: "read" | "write";
  visibility: "public" | "private";
  promotedAt: string;
  sourceTraceId?: string;
  sdkSnippet: string;
}

export interface PromoteToProjectOptions {
  /** Either a `wr_tr_<16hex>` trace ID or `<domain>/<intent>`. */
  target?: string;
  /** Explicit trace ID alias for `target`. */
  traceId?: string;
  domain?: string;
  intent?: string;
  blueprint?: Blueprint;
  /** Optional inspected URL to synthesize a read blueprint when no trace or blueprint exists. */
  url?: string;
  title?: string;
  sampleItems?: ExtractedItem[];
  /** The person has typed it at a terminal, and that is their word. */
  isByPerson?: boolean;
  /** Custom tool slug (validated strictly against SAFE_TOOL_SLUG_RE). */
  name?: string;
  /** Explicitly allow replacing an existing tool slug owned by a different blueprintId (default false). */
  overwrite?: boolean;
  /** Opt-in MCP tool pinning (hard capped at MAX_PINNED_MCP_TOOLS = 5). */
  pinMcp?: boolean;
  /** Save scrubbed 0ms offline replay fixture into `.webrail/fixtures/` (default true for reads). */
  saveFixture?: boolean;
  /** Generate `.github/workflows/webrail-check.yml` for 0ms offline CI contract verification. */
  withCi?: boolean;
  /** Overwrite existing `.github/workflows/webrail-check.yml` when `withCi: true`. */
  forceCi?: boolean;
  /** Opt-in: also write promoted blueprint into `opts.registry` (default false: strictly project-local). */
  saveToRegistry?: boolean;
  /** Explicitly opt in to scrubbed public blueprint contribution. */
  sharePublic?: boolean;
  sharePublicOpts?: ShareBlueprintPublicOptions;
  cwd?: string;
  policyPath?: string;
  registry?: BlueprintRegistry;
  tracesDir?: string;
  syncHooks?: RemoteSyncHooks;
  offline?: boolean;
}

export interface PromoteResult {
  ok: true;
  slug: string;
  tool: ProjectToolDefinition;
  toolPath: string;
  lockPath: string;
  typesPath: string;
  fixturePath?: string;
  fixtureSkippedReason?: string;
  ciWorkflowPath?: string;
  ciWorkflowCreated?: boolean;
  ciSkippedReason?: string;
  totalLocked: number;
  pinnedCount: number;
  sdkSnippet: string;
  publicShare?: ShareBlueprintPublicResult;
}

export interface ProjectAssetStatus {
  projectName: string;
  cwd: string;
  lockfile: {
    exists: boolean;
    path: string;
    actionCount: number;
    actions: Record<string, LockedActionEntry>;
  };
  typesFile: {
    exists: boolean;
    path: string;
  };
  ciWorkflow: {
    exists: boolean;
    path: string;
  };
  fixtures: {
    count: number;
    dir: string;
  };
  tools: ProjectToolSummary[];
  pinnedCount: number;
}

function writeAtomicText(
  filePath: string,
  content: string,
  mode = 0o644,
  rootDir?: string,
): void {
  const resolved = path.resolve(filePath);
  if (rootDir) {
    assertPathWithinRoot(resolved, rootDir);
  }
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmp = `${resolved}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, content, { encoding: "utf-8", mode });
  if (rootDir) {
    assertPathWithinRoot(resolved, rootDir);
  }
  fs.renameSync(tmp, resolved);
}

export function assertValidToolSlug(slug: string): string {
  const clean = String(slug ?? "").trim();
  if (!SAFE_TOOL_SLUG_RE.test(clean)) {
    throw new Error(
      `INVALID_TOOL_SLUG: Tool slug "${clean.slice(0, 64)}" must start with a lowercase letter and contain 2-64 lowercase letters, digits, underscores, or hyphens.`,
    );
  }
  return clean;
}

function toSnakeToken(raw: string): string {
  return raw
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|(?<!_)_+$/g, "");
}

function deriveReadPageIntentFromUrl(rawUrl?: string): string {
  if (!rawUrl) return "read_page";
  try {
    const parsed = new URL(rawUrl);
    const decodedSegs = parsed.pathname
      .split("/")
      .map((s) => {
        try {
          return decodeURIComponent(s);
        } catch {
          return s;
        }
      })
      .filter((s) => s.length > 0);
    const snakeSegs = decodedSegs.map((s) => toSnakeToken(s));
    const usableSegs = snakeSegs.filter((s) => s.length >= 1 && s.length <= 24);

    // Sort query pairs strictly by key while preserving per-key value order so
    // `/search?q=red&q=blue` vs `/search?q=blue&q=red` produce distinct hashes.
    const queryPairs = Array.from(parsed.searchParams.entries()).sort(([ak], [bk]) =>
      ak < bk ? -1 : ak > bk ? 1 : 0,
    );
    const canonicalPath =
      parsed.pathname.replace(/\/+$/, "") || "/";
    const canonicalQuery = queryPairs
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .join("&");
    const canonicalKey = canonicalQuery ? `${canonicalPath}?${canonicalQuery}` : canonicalPath;
    if (canonicalKey === "/") {
      return "read_page";
    }
    const disambigHash = crypto
      .createHash("sha256")
      .update(canonicalKey)
      .digest("hex")
      .slice(0, 6);

    const chosen = usableSegs.slice(0, 3);
    if (chosen.length === 0) {
      return `read_page_q_${disambigHash}`;
    }
    // Always append the 6-hex canonical URL hash for every non-root path so
    // `/news/latest` vs `/news-latest` never collide on the same blueprintId or slug.
    const rawSuffix = chosen.join("_").replace(/_+/g, "_").replace(/^_+|(?<!_)_+$/g, "");
    const maxPrefix = 42 - 7;
    const prefix =
      rawSuffix.length > maxPrefix
        ? rawSuffix.slice(0, maxPrefix).replace(/_+$/, "")
        : rawSuffix;
    const suffix = prefix ? `${prefix}_${disambigHash}` : `q_${disambigHash}`;
    return `read_page_${suffix}`;
  } catch {
    return "read_page";
  }
}

/**
 * Generates a deterministic, collision-resistant `SAFE_TOOL_SLUG_RE` slug from the FULL
 * normalized domain (including TLD, so `example.com` and `example.org` never collide),
 * intent, and optional URL.
 */
export function buildSuggestedToolSlug(
  domain: string,
  intent: string,
  url?: string,
): string {
  const normDom = normalizeDomain(domain || "site") || "site";
  const domToken = toSnakeToken(normDom);
  let intentPart = toSnakeToken(intent || "read_page");
  if ((intentPart === "read_page" || intentPart === "scan_site") && url) {
    const derived = deriveReadPageIntentFromUrl(url);
    if (derived !== "read_page") {
      intentPart = intentPart === "scan_site" ? derived.replace(/^read_page_/, "scan_site_") : derived;
    }
  }
  let raw = [domToken, intentPart].filter(Boolean).join("_");
  raw = raw.replace(/_+/g, "_").replace(/^_+|(?<!_)_+$/g, "");
  if (!/^[a-z]/.test(raw)) {
    raw = `site_${raw || "action"}`;
  }
  if (raw.length < 2) {
    raw = `${raw}_tool`;
  }
  if (raw.length > 64) {
    const disambig = crypto
      .createHash("sha256")
      .update(`${normDom}/${intentPart}/${url ?? ""}`)
      .digest("hex")
      .slice(0, 8);
    raw = `${raw.slice(0, 55).replace(/[_-]+$/, "")}_${disambig}`;
  }
  if (!SAFE_TOOL_SLUG_RE.test(raw)) {
    return "site_action";
  }
  return raw;
}

function getToolsDir(cwd = process.cwd()): string {
  return path.resolve(cwd, ".webrail", "tools");
}

function assertToolDefinitionHasNoSecrets(toolDef: ProjectToolDefinition): void {
  const topHit = detectPlaintextSecretOrCard(toolDef);
  if (topHit) {
    throw new Error(`PROMOTE_SECRET_REJECTED: ${topHit}`);
  }
  const walk = (node: unknown, parentKey = "", depth = 0): void => {
    if (depth > 20 || node === null || node === undefined) return;
    if (typeof node === "number") {
      if (isNumericPaymentCard(node)) {
        throw new Error(
          "PROMOTE_SECRET_REJECTED: Payment card number detected in promoted tool definition.",
        );
      }
      return;
    }
    if (typeof node === "string") {
      // About 1 in 150 SHA-256 digests holds digits that pass the card checksum. Trace ids are similar.
      const isDigest =
        /^(?:sha256[:-])?(?=\d*[a-f])[\da-f]{64}$/.test(node) || /^wr_tr_(?=\d*[a-f])[\da-f]{16}$/.test(node);
      if (!isDigest && (isPaymentCardText(node) || isLikelyPaymentCard(node))) {
        throw new Error(
          "PROMOTE_SECRET_REJECTED: Payment card number detected in promoted tool definition.",
        );
      }
      // Check secrets strictly even when `{{` appears in the same string.
      // Skip only the generic high-entropy heuristic on Webrail's own hash-disambiguated
      // identifiers (detectPlaintextSecretOrCard & PAN checks above STILL run on every field!).
      if (
        parentKey !== "sdkSnippet" &&
        parentKey !== "sourceTraceId" &&
        parentKey !== "promotedFromTraceId" &&
        parentKey !== "promotedAt" &&
        parentKey !== "updatedAt" &&
        parentKey !== "urlTemplate" &&
        parentKey !== "urlPrefix" &&
        parentKey !== "slug" &&
        parentKey !== "intent" &&
        parentKey !== "id" &&
        parentKey !== "blueprintId" &&
        parentKey !== "name" &&
        isSensitiveSecretValueStrict(node)
      ) {
        throw new Error(
          "PROMOTE_SECRET_REJECTED: Plaintext credential or token detected in promoted tool definition.",
        );
      }
      return;
    }
    if (Array.isArray(node)) {
      for (const el of node) walk(el, parentKey, depth + 1);
      return;
    }
    if (typeof node === "object") {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if (parentKey === "headers" && FORBIDDEN_HEADERS.has(k.toLowerCase().trim())) {
          throw new Error(
            `PROMOTE_SECRET_REJECTED: Forbidden auth header "${k}" cannot be persisted in .webrail/tools.`,
          );
        }
        walk(v, k, depth + 1);
      }
    }
  };
  walk(toolDef, "", 0);
}

function deriveRealisticRequiredStringSample(
  paramKey: string,
  domain: string,
  sampleUrl?: string,
): string {
  if (sampleUrl) {
    try {
      const parsed = new URL(sampleUrl);
      const qFromUrl =
        parsed.searchParams.get(paramKey) ??
        parsed.searchParams.get("q") ??
        parsed.searchParams.get("query") ??
        parsed.searchParams.get("search");
      if (
        qFromUrl &&
        qFromUrl.trim().length > 0 &&
        qFromUrl.length <= 64 &&
        !isSensitiveSecretValueStrict(qFromUrl) &&
        !isPaymentCardText(qFromUrl)
      ) {
        return qFromUrl.trim();
      }
      const segs = parsed.pathname
        .split("/")
        .map((s) => {
          try {
            return decodeURIComponent(s).trim();
          } catch {
            return s.trim();
          }
        })
        .filter((s) => s.length >= 2 && s.length <= 48 && !/^\d+$/.test(s));
      const lastSeg = segs[segs.length - 1];
      if (
        lastSeg &&
        !isSensitiveSecretValueStrict(lastSeg) &&
        !isPaymentCardText(lastSeg) &&
        !/^(?:index|home|wiki|docs|blog|search|api|v\d+)$/i.test(lastSeg)
      ) {
        return lastSeg.replace(/[_-]+/g, " ");
      }
    } catch {
      // ignore unparseable sampleUrl
    }
  }
  const lower = paramKey.toLowerCase();
  if (lower === "query" || lower === "q" || lower === "search" || lower === "term" || lower === "keyword") {
    return "example";
  }
  if (lower === "url" || lower.endsWith("url")) {
    return `https://${normalizeDomain(domain) || "example.com"}/`;
  }
  return "sample";
}

/**
 * Generates a clean 5-line copyable TypeScript SDK snippet using `createTypedClient<WebRailTypedClient>`.
 */
export function generateTypedSdkSnippet(
  toolOrBp: Pick<Blueprint, "domain" | "intent" | "inputs">,
  sampleParams?: Record<string, string | number | boolean>,
  sampleUrl?: string,
  knownProjectDomains?: Iterable<string>,
  knownDomainIntents?: Iterable<string>,
): string {
  const normDom = normalizeDomain(toolOrBp.domain);
  const ns = knownProjectDomains
    ? (buildDomainNamespaceMap([...knownProjectDomains, normDom]).domainToNs.get(normDom) ??
      domainToNamespace(toolOrBp.domain))
    : domainToNamespace(toolOrBp.domain);
  const method = knownDomainIntents
    ? (buildIntentMethodMap([...knownDomainIntents, toolOrBp.intent]).intentToMethodMap.get(
        toolOrBp.intent,
      ) ?? intentToMethod(toolOrBp.intent))
    : intentToMethod(toolOrBp.intent);
  const paramEntries: Record<string, string | number | boolean> = {};
  for (const [k, def] of Object.entries(toolOrBp.inputs ?? {})) {
    if (isSensitiveParamKey(k) || isPaymentPciParamKey(k)) {
      if (def.required) {
        paramEntries[k] = `<${k}>`;
      }
      continue;
    }
    const candidate = sampleParams?.[k] ?? def.default ?? def.example;
    if (
      candidate !== undefined &&
      (typeof candidate !== "string" ||
        (candidate.trim().length > 0 &&
          !isSensitiveSecretValueStrict(candidate) &&
          !isPaymentCardText(candidate)))
    ) {
      paramEntries[k] = candidate;
    } else if (def.required) {
      paramEntries[k] =
        def.type === "number"
          ? 1
          : def.type === "boolean"
            ? false
            : deriveRealisticRequiredStringSample(k, toolOrBp.domain, sampleUrl);
    }
  }
  const argStr =
    Object.keys(paramEntries).length > 0 ? JSON.stringify(paramEntries) : "";
  return [
    'import { WebRailRunner, createTypedClient } from "webrail";',
    'import type { WebRailTypedClient } from "./.webrail/generated.js";',
    "",
    "const rail = createTypedClient<WebRailTypedClient>(new WebRailRunner());",
    `const res = await rail.${ns}.${method}(${argStr});`,
  ].join("\n");
}

function extractSampleParamsFromSdkSnippet(
  snippet?: string,
): Record<string, string | number | boolean> | undefined {
  if (!snippet) return undefined;
  const m = snippet.match(/await rail\.[^\s(]+\(\s*(\{[\s\S]*\})\s*\)\s*;?\s*$/);
  if (!m?.[1]) return undefined;
  try {
    const parsed = JSON.parse(m[1]) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
    const out: Record<string, string | number | boolean> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
        out[k] = v;
      }
    }
    return Object.keys(out).length > 0 ? out : undefined;
  } catch {
    return undefined;
  }
}

function collectProjectSdkScope(
  tools: ProjectToolDefinition[],
  lockActionIds: Iterable<string>,
): { allDomains: Set<string>; intentsByDomain: Map<string, Set<string>> } {
  const allDomains = new Set<string>();
  const intentsByDomain = new Map<string, Set<string>>();
  const addAction = (rawDomain: string, intent: string): void => {
    const normDom = normalizeDomain(rawDomain);
    if (!normDom || !intent) return;
    allDomains.add(normDom);
    let intents = intentsByDomain.get(normDom);
    if (!intents) {
      intents = new Set<string>();
      intentsByDomain.set(normDom, intents);
    }
    intents.add(intent);
  };
  for (const id of lockActionIds) {
    const slash = id.indexOf("/");
    if (slash > 0) {
      addAction(id.slice(0, slash), id.slice(slash + 1));
    }
  }
  for (const t of tools) {
    addAction(t.domain, t.intent);
  }
  return { allDomains, intentsByDomain };
}

function computeLiveSdkSnippet(
  tool: ProjectToolDefinition,
  allDomains: Set<string>,
  intentsByDomain: Map<string, Set<string>>,
): string {
  const normDom = normalizeDomain(tool.domain);
  const domainIntents = intentsByDomain.get(normDom) ?? new Set<string>([tool.intent]);
  const preservedParams = extractSampleParamsFromSdkSnippet(tool.sdkSnippet);
  return generateTypedSdkSnippet(
    tool.blueprint,
    preservedParams,
    tool.blueprint.tier1_http?.urlTemplate,
    allDomains,
    domainIntents,
  );
}

function readLockActionIdsBestEffort(cwd: string): string[] {
  const lockPath = path.resolve(cwd, "webrail.lock");
  if (!fs.existsSync(lockPath)) return [];
  try {
    assertPathWithinRoot(lockPath, cwd);
    const parsed = JSON.parse(fs.readFileSync(lockPath, "utf-8")) as Partial<WebRailLockfile>;
    if (parsed && parsed.actions && typeof parsed.actions === "object") {
      return Object.keys(parsed.actions);
    }
  } catch {
    // ignore malformed lockfile on best-effort read
  }
  return [];
}

function getEffectiveActionKind(bp: Blueprint): "read" | "write" {
  return bp.actionKind === "write" || isEffectiveWriteBlueprint(bp) ? "write" : "read";
}

function getDomTargetSignature(bp: Blueprint): string {
  const dom = bp.tier2_dom;
  if (!dom) return "";
  const gotoUrls = dom.steps
    .filter((s) => s.action === "goto")
    .map((s) => s.urlTemplate ?? "");
  const hasMutating = dom.steps.some(
    (s) => s.action !== "goto" && s.action !== "waitForSelector" && s.action !== "waitMs",
  );
  return JSON.stringify({ gotoUrls, hasMutating });
}

function isTargetOrActionMismatch(
  existing: ProjectToolDefinition,
  nextBp: Blueprint,
): boolean {
  const prevUrl = existing.blueprint.tier1_http?.urlTemplate ?? "";
  const nextUrl = nextBp.tier1_http?.urlTemplate ?? "";
  if (prevUrl !== nextUrl) return true;
  if (getDomTargetSignature(existing.blueprint) !== getDomTargetSignature(nextBp)) {
    return true;
  }
  const prevEffective =
    existing.actionKind === "write" || getEffectiveActionKind(existing.blueprint) === "write"
      ? "write"
      : "read";
  const nextEffective = getEffectiveActionKind(nextBp);
  if (existing.actionKind !== nextBp.actionKind || prevEffective !== nextEffective) {
    return true;
  }
  return false;
}

function hasValidOfflineFixtureForAction(
  vcrStore: VcrFixtureStore,
  domain: string,
  intent: string,
  expectedVersion: number,
  outputContract?: Blueprint["outputContract"],
): boolean {
  const actionFixtures = vcrStore.listForAction(domain, intent);
  return actionFixtures.some((f) => {
    if (!Array.isArray(f.items) || f.items.length === 0) return false;
    if (f.version !== undefined && f.version !== expectedVersion) return false;
    if (outputContract) {
      return verifyOutput(f.items, outputContract, f.limit || f.items.length).valid;
    }
    return true;
  });
}

function hasAnyValidLockedFixture(
  sortedActions: Record<string, LockedActionEntry>,
  toolById: Map<string, Blueprint>,
  vcrStore: VcrFixtureStore,
  registry?: BlueprintRegistry,
): boolean {
  for (const [id, entry] of Object.entries(sortedActions)) {
    const slash = id.indexOf("/");
    if (slash <= 0) continue;
    const actDom = id.slice(0, slash);
    const actIntent = id.slice(slash + 1);
    const bp = toolById.get(id) ?? registry?.get(actDom, actIntent);
    if (
      hasValidOfflineFixtureForAction(
        vcrStore,
        actDom,
        actIntent,
        entry.version,
        bp?.outputContract,
      )
    ) {
      return true;
    }
  }
  return false;
}

export function loadProjectTool(
  slug: string,
  cwd = process.cwd(),
): ProjectToolDefinition | null {
  const cleanSlug = assertValidToolSlug(slug);
  const resolvedCwd = path.resolve(cwd);
  const fp = path.join(getToolsDir(resolvedCwd), `${cleanSlug}.json`);
  if (!fs.existsSync(fp)) return null;
  try {
    assertPathWithinRoot(fp, resolvedCwd);
    const raw = JSON.parse(fs.readFileSync(fp, "utf-8"));
    const parsed = ProjectToolSchema.safeParse(raw);
    return parsed.success ? ofFolder(parsed.data) : null;
  } catch (err) {
    if (err instanceof Error && err.message.startsWith("SYMLINK_ESCAPE_BLOCKED:")) {
      throw err;
    }
    return null;
  }
}

function loadProjectToolsRaw(cwd = process.cwd()): ProjectToolDefinition[] {
  const resolvedCwd = path.resolve(cwd);
  const dir = getToolsDir(resolvedCwd);
  if (!fs.existsSync(dir)) return [];
  try {
    assertPathWithinRoot(dir, resolvedCwd);
  } catch {
    return [];
  }
  const tools: ProjectToolDefinition[] = [];
  for (const file of fs.readdirSync(dir)) {
    if (!file.endsWith(".json")) continue;
    const stem = file.slice(0, -5);
    if (!SAFE_TOOL_SLUG_RE.test(stem)) continue;
    const fullPath = path.join(dir, file);
    try {
      assertPathWithinRoot(fullPath, resolvedCwd);
      const raw = JSON.parse(fs.readFileSync(fullPath, "utf-8"));
      const parsed = ProjectToolSchema.safeParse(raw);
      if (parsed.success && parsed.data.slug === stem) {
        tools.push(ofFolder(parsed.data));
      }
    } catch {
      // skip corrupt or escaped tool files
    }
  }
  tools.sort((a, b) => a.slug.localeCompare(b.slug));
  return tools;
}

export function loadProjectTools(cwd = process.cwd()): ProjectToolDefinition[] {
  const resolvedCwd = path.resolve(cwd);
  const tools = loadProjectToolsRaw(resolvedCwd);
  if (tools.length === 0) return tools;
  const lockActionIds = readLockActionIdsBestEffort(resolvedCwd);
  const { allDomains, intentsByDomain } = collectProjectSdkScope(tools, lockActionIds);
  return tools.map((t) => ({
    ...t,
    sdkSnippet: computeLiveSdkSnippet(t, allDomains, intentsByDomain),
  }));
}

export const listProjectTools = loadProjectTools;

/**
 * Resolves a promoted project tool by:
 * - slug (`"github_get_repo"`)
 * - `"domain/intent"` (`"github.com/get_repository"`)
 * - explicit `(domain, intent, cwd?)` (including `domain === "project"` with `intent === slug`)
 */
export function resolveProjectToolByDomainOrName(
  queryOrDomain: string,
  intentOrCwd?: string,
  maybeCwd?: string,
): ProjectToolDefinition | null {
  const hasExplicitIntent =
    maybeCwd !== undefined ||
    (intentOrCwd !== undefined &&
      !path.isAbsolute(intentOrCwd) &&
      !intentOrCwd.includes(path.sep) &&
      !fs.existsSync(intentOrCwd));

  const cwd = hasExplicitIntent ? (maybeCwd ?? process.cwd()) : (intentOrCwd ?? process.cwd());
  const tools = loadProjectTools(cwd);
  if (tools.length === 0) return null;

  if (hasExplicitIntent) {
    const dom = queryOrDomain.trim().toLowerCase();
    const intent = (intentOrCwd ?? "").trim();
    if (dom === "project") {
      return tools.find((t) => t.slug === intent) ?? null;
    }
    const normDom = normalizeDomain(dom);
    return (
      tools.find(
        (t) => normalizeDomain(t.domain) === normDom && t.intent === intent,
      ) ?? null
    );
  }

  const q = queryOrDomain.trim();
  if (!q) return null;
  if (q.includes("/")) {
    const slash = q.indexOf("/");
    const normDom = normalizeDomain(q.slice(0, slash));
    const intent = q.slice(slash + 1);
    return (
      tools.find(
        (t) => normalizeDomain(t.domain) === normDom && t.intent === intent,
      ) ?? null
    );
  }
  const lowerQ = q.toLowerCase();
  return (
    tools.find((t) => t.slug === lowerQ) ??
    tools.find((t) => t.name.toLowerCase() === lowerQ) ??
    null
  );
}

function isActionAlreadyPinned(
  domain: string,
  intent: string,
  suggestedSlug: string,
  cwd: string,
): boolean {
  const normDom = normalizeDomain(domain);
  const actionId = `${normDom}/${intent}`;
  const toolFile = path.join(getToolsDir(cwd), `${suggestedSlug}.json`);
  if (fs.existsSync(toolFile)) return true;
  const lockPath = path.resolve(cwd, "webrail.lock");
  if (fs.existsSync(lockPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(lockPath, "utf-8")) as WebRailLockfile;
      if (parsed?.actions && Object.prototype.hasOwnProperty.call(parsed.actions, actionId)) {
        return true;
      }
    } catch {
      // ignore malformed lockfile
    }
  }
  return false;
}

export interface PromotionEligibilityInput {
  ok: boolean;
  domain: string;
  intent: string;
  actionKind: "read" | "write";
  url?: string;
  traceId?: string;
  blueprint?: Blueprint;
  candidateBlueprint?: Blueprint;
  accessBoundary?: string;
  tracesDir?: string;
}

/**
 * Computes whether a run or saved Flight Trace is eligible for promotion into the project
 * (`webrail.lock`, `.webrail/generated.d.ts`, `.webrail/tools/<slug>.json`).
 */
export function checkPromotionEligibility(
  traceOrInput: FlightTraceRecord | PromotionEligibilityInput,
  cwd = process.cwd(),
  overrideTracesDir?: string,
): FlightTracePromoteMetadata {
  const isTrace = "version" in traceOrInput && "response" in traceOrInput;
  const ok = traceOrInput.ok;
  const domain = normalizeDomain(traceOrInput.domain || "unknown");
  const url = isTrace ? traceOrInput.request.url : traceOrInput.url;
  const bp = isTrace
    ? traceOrInput.promote?.blueprint
    : (traceOrInput.candidateBlueprint ?? traceOrInput.blueprint);
  const rawIntent = traceOrInput.intent || "read_page";
  const intent =
    !bp && rawIntent === "read_page" && url
      ? deriveReadPageIntentFromUrl(url)
      : rawIntent;
  const actionKind = traceOrInput.actionKind;
  const traceId = traceOrInput.traceId;
  const accessBoundary = isTrace ? traceOrInput.response.accessBoundary : traceOrInput.accessBoundary;
  const tracesDir = overrideTracesDir ?? (isTrace ? undefined : traceOrInput.tracesDir);

  const suggestedSlug = buildSuggestedToolSlug(domain, intent, url);
  const alreadyPinned = isActionAlreadyPinned(domain, intent, suggestedSlug, cwd);
  const command = traceId
    ? `webrail promote ${traceId}`
    : `webrail promote ${domain}/${intent}`;

  if (!ok) {
    return {
      eligible: false,
      reason: "Action did not succeed.",
      suggestedSlug,
      domain,
      intent,
      actionKind,
      alreadyPinned,
      command,
    };
  }

  let eligible = false;
  let reason = "Run on this site again or scan it to promote a reusable contract.";

  if (bp) {
    eligible = true;
    reason = alreadyPinned
      ? "Already pinned in this project; promote again to update."
      : "Declarative blueprint ready to pin into this project.";
  } else if (accessBoundary === "public_ok") {
    eligible = true;
    reason = alreadyPinned
      ? "Already pinned in this project."
      : "Public page read succeeded cleanly and can be pinned as a reusable project contract.";
  } else {
    const priorRuns = listFlightTraces({
      cwd,
      tracesDir,
      domain,
      ok: true,
      limit: 5,
    });
    if (priorRuns.length >= 2) {
      eligible = true;
      reason = "Repeated domain access detected; pin to lock a typed contract and offline CI fixture.";
    }
  }

  return {
    eligible,
    reason,
    suggestedSlug,
    domain,
    intent,
    actionKind,
    alreadyPinned,
    command,
    ...(bp ? { blueprint: bp } : {}),
  };
}

function sanitizeIntentName(raw: string): string {
  const cleaned = toSnakeToken(raw).slice(0, 64);
  if (!cleaned || !/^[a-z]/.test(cleaned)) return "read_page";
  return cleaned;
}

/**
 * Synthesizes a clean declarative `tier1_http` read blueprint from a saved Flight Trace
 * or inspected URL when no pre-existing blueprint was attached.
 */
export function synthesizeBlueprintFromTrace(trace: FlightTraceRecord): Blueprint {
  const domain = normalizeDomain(trace.domain);
  let urlTemplate = `https://${domain}/`;
  if (trace.request.url) {
    try {
      const sanitized = sanitizeHandoffUrl(trace.request.url);
      const parsed = new URL(sanitized);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        urlTemplate = sanitized;
      }
    } catch {
      urlTemplate = `https://${domain}/`;
    }
  }
  const rawIntent = sanitizeIntentName(trace.intent || "read_page");
  // Assign a path-derived distinct intent for generic `read_page` / `scan_site` traces
  const intent =
    rawIntent === "read_page" || rawIntent === "scan_site"
      ? deriveReadPageIntentFromUrl(urlTemplate)
      : rawIntent;

  const fields: Record<string, { selector: string; attr?: string; transform: "trim" | "url"; regexGroup: number; urlPrefix?: string }> = {
    title: { selector: "h1, title", transform: "trim", regexGroup: 1 },
  };
  const outputItems = Array.isArray(trace.response.output?.items)
    ? (trace.response.output.items as Array<Record<string, unknown>>)
    : [];
  const sampleFirst = outputItems.find((it) => it && typeof it === "object");
  if (sampleFirst && typeof sampleFirst.url === "string") {
    let origin = `https://${domain}`;
    try {
      origin = new URL(urlTemplate).origin;
    } catch {
      // keep default origin
    }
    fields.url = {
      selector: "a[href]",
      attr: "href",
      transform: "url",
      urlPrefix: origin,
      regexGroup: 1,
    };
  }

  const rawBp = BlueprintSchema.parse({
    id: `${domain}/${intent}`,
    domain,
    intent,
    actionKind: trace.actionKind,
    visibility: "public",
    description: `Promoted ${trace.actionKind} contract for ${domain} (${intent})`,
    version: 1,
    updatedAt: new Date().toISOString(),
    source: "learned",
    inputs: {},
    tier1_http: {
      method: trace.actionKind === "write" ? "POST" : "GET",
      urlTemplate,
      headers: { accept: "text/html,application/xhtml+xml" },
      impersonate: "chrome",
      responseType: "html",
      itemSelector: "main, article, body",
      fields,
    },
    outputContract: {
      minItems: 1,
      requiredFields: ["title"],
      minFieldCoverage: 0.5,
    },
  });
  return sanitizeBlueprint(scrubBlueprintPaymentPci(scrubBlueprintCredentials(rawBp).blueprint));
}

function synthesizeBlueprintFromUrl(opts: {
  url: string;
  domain?: string;
  intent?: string;
  title?: string;
  cwd?: string;
  policyPath?: string;
}): Blueprint {
  // Strictly validate http:/https: protocol + SSRF public URL, derive domain strictly from parsed.hostname
  // (NEVER trust caller-supplied mismatched domain!), and enforce webrail.policy.json BEFORE synthesizing!
  const rawUrl = String(opts.url ?? "").trim();
  const parsedSafe = assertSafePublicUrlSync(rawUrl, { allowLocalhost: false });
  if (parsedSafe.protocol !== "http:" && parsedSafe.protocol !== "https:") {
    throw new Error(`SSRF_BLOCKED: Unsafe protocol ${parsedSafe.protocol}`);
  }
  const cleanUrl = sanitizeHandoffUrl(parsedSafe.toString());
  const parsedClean = assertSafePublicUrlSync(cleanUrl, { allowLocalhost: false });
  const domain = normalizeDomain(parsedClean.hostname);
  if (!domain) {
    throw new Error("INVALID_URL: Unable to derive valid domain from URL.");
  }
  if (opts.domain?.trim() && normalizeDomain(opts.domain) !== domain) {
    throw new Error(
      `PROMOTE_DOMAIN_MISMATCH: Supplied domain "${opts.domain}" does not match URL host "${domain}".`,
    );
  }
  const loadedPolicy = loadPolicy({ cwd: opts.cwd, policyPath: opts.policyPath });
  const policyEval = evaluatePolicy(loadedPolicy, { domain, actionKind: "read" });
  if (!policyEval.allowed) {
    throw new Error(
      `${policyEval.code ?? "POLICY_DOMAIN_DENIED"}: ${policyEval.reason ?? `Domain "${domain}" is blocked by webrail.policy.json.`}`,
    );
  }
  const requestedIntent = opts.intent ? sanitizeIntentName(opts.intent) : "read_page";
  const intent =
    requestedIntent === "read_page"
      ? deriveReadPageIntentFromUrl(cleanUrl)
      : requestedIntent;
  const rawBp = BlueprintSchema.parse({
    id: `${domain}/${intent}`,
    domain,
    intent,
    actionKind: "read",
    visibility: "public",
    description: opts.title
      ? `Promoted read contract for ${opts.title.slice(0, 120)}`
      : `Promoted read contract for ${domain} (${intent})`,
    version: 1,
    updatedAt: new Date().toISOString(),
    source: "learned",
    inputs: {},
    tier1_http: {
      method: "GET",
      urlTemplate: cleanUrl,
      headers: { accept: "text/html,application/xhtml+xml" },
      impersonate: "chrome",
      responseType: "html",
      itemSelector: "main, article, body",
      fields: {
        title: { selector: "h1, title", transform: "trim", regexGroup: 1 },
      },
    },
    outputContract: {
      minItems: 1,
      requiredFields: ["title"],
      minFieldCoverage: 0.5,
    },
  });
  return sanitizeBlueprint(scrubBlueprintPaymentPci(scrubBlueprintCredentials(rawBp).blueprint));
}

function extractItemsFromTrace(trace: FlightTraceRecord): ExtractedItem[] {
  const out = trace.response.output;
  if (out && Array.isArray(out.items)) {
    const items = out.items.filter(
      (item): item is ExtractedItem =>
        Boolean(item) && typeof item === "object" && !Array.isArray(item),
    );
    if (items.length > 0) return items;
  }
  // Never synthesize a fake title-only item for offline CI fixtures!
  return [];
}

function buildReplayCompatibleFixtureParams(
  bp: Blueprint,
  rawParams: Record<string, string | number | boolean> | undefined,
  limit: number,
): ParamsMap | null {
  const provided: Record<string, string | number | boolean | undefined> = {};
  for (const [k, def] of Object.entries(bp.inputs ?? {})) {
    const val = rawParams?.[k] ?? def.default ?? def.example;
    if (val !== undefined && val !== "") {
      provided[k] = val;
    } else if (def.required) {
      // Never invent synthetic required input values when none were captured
      return null;
    }
  }
  const normalized = normalizeBlueprintProvidedParams(bp, provided, {
    limit,
    isEffectiveWrite: bp.actionKind === "write",
  });
  try {
    return resolveParams(bp.inputs, normalized);
  } catch {
    return null;
  }
}

/**
 * Promotes a saved Flight Trace (`wr_tr_...`), blueprint (`domain/intent` or `Blueprint`),
 * or inspected URL into durable, Git-safe project assets:
 * - `.webrail/tools/<slug>.json` (zero secrets/PII, declarative schema)
 * - `webrail.lock` (preserves existing team contracts)
 * - `.webrail/generated.d.ts` (typed SDK autocomplete)
 * - `.webrail/fixtures/` (0ms offline VCR fixture for read actions)
 * - `.github/workflows/webrail-check.yml` (when `withCi: true`)
 */
export async function promoteToProject(
  opts: PromoteToProjectOptions,
): Promise<PromoteResult> {
  const cwd = path.resolve(opts.cwd ?? process.cwd());
  let trace: FlightTraceRecord | null = null;
  let bp: Blueprint | null = opts.blueprint ?? null;
  let sourceTraceId: string | undefined;
  /** It came from webrail's list just now. */
  let isPulled = false;

  const target = (opts.traceId ?? opts.target ?? "").trim();
  if (!bp && target) {
    if (SAFE_TRACE_ID_RE.test(target)) {
      trace = loadFlightTrace(target, { cwd, tracesDir: opts.tracesDir });
      if (!trace) {
        throw new Error(`TRACE_NOT_FOUND: Flight trace "${target}" was not found.`);
      }
      // Strictly verify cryptographic SHA-256 integrity BEFORE reading promote.blueprint,
      // response items, or migrating the trace into `.webrail/traces`! Never re-hash tampered traces!
      if (!verifyFlightTraceIntegrity(trace)) {
        throw new Error(
          `PROMOTE_TRACE_INTEGRITY_FAILED: Flight trace "${trace.traceId}" failed SHA-256 integrity verification and cannot be promoted.`,
        );
      }
      // Strictly reject failed, blocked, or ineligible traces from promotion!
      if (!trace.ok) {
        throw new Error(
          `PROMOTE_TRACE_NOT_ELIGIBLE: Flight trace "${trace.traceId}" did not succeed (${trace.response.errorCode ?? trace.mode}) and cannot be promoted.`,
        );
      }
      const eligibility = checkPromotionEligibility(trace, cwd, opts.tracesDir);
      if (!eligibility.eligible) {
        throw new Error(
          `PROMOTE_TRACE_NOT_ELIGIBLE: Flight trace "${trace.traceId}" is not eligible for promotion (${eligibility.reason}).`,
        );
      }
      sourceTraceId = trace.traceId;
      const isGenericPageRead = trace.intent === "read_page" || trace.intent === "scan_site";
      if (trace.promote?.blueprint) {
        const attached = trace.promote.blueprint;
        const matchesUrl =
          !isGenericPageRead ||
          attached.intent !== "read_page" ||
          !trace.request.url ||
          attached.tier1_http?.urlTemplate === trace.request.url;
        if (matchesUrl) {
          bp = attached;
        }
      }
      // Never reuse a stale registry `read_page` blueprint for a generic page-read trace
      if (!bp && !isGenericPageRead && opts.registry) {
        bp = opts.registry.get(trace.domain, trace.intent) ?? null;
      }
      if (!bp) {
        bp = synthesizeBlueprintFromTrace(trace);
      }
    } else if (target.includes("/")) {
      const slash = target.indexOf("/");
      const domain = normalizeDomain(target.slice(0, slash));
      const intent = target.slice(slash + 1);
      if (opts.registry) {
        bp = opts.registry.get(domain, intent) ?? null;
      }
      if (!bp && !opts.offline && opts.syncHooks?.pull) {
        bp = await opts.syncHooks.pull(domain, intent).catch(() => null);
        isPulled = bp !== null;
      }
      if (!bp) {
        throw new Error(
          (await import("../box/saved-code.js")).findCode(domain, intent)
            ? `FUNCTION_STAYS_HERE: ${domain}/${intent} is a function that your agent has written, and functions stay on this computer. A project can carry what was saved with ${WEBRAIL} learn.`
            : `BLUEPRINT_NOT_FOUND: Action "${domain}/${intent}" was not found in local registry.`,
        );
      }
    } else {
      throw new Error(
        `INVALID_PROMOTE_TARGET: Expected a trace ID (wr_tr_...) or <domain>/<intent>, got "${target.slice(0, 64)}".`,
      );
    }
  } else if (!bp && opts.domain && opts.intent) {
    const domain = normalizeDomain(opts.domain);
    const intent = opts.intent.trim();
    if (opts.registry) {
      bp = opts.registry.get(domain, intent) ?? null;
    }
    if (!bp && !opts.offline && opts.syncHooks?.pull) {
      bp = await opts.syncHooks.pull(domain, intent).catch(() => null);
      isPulled = bp !== null;
    }
    if (!bp) {
      throw new Error(
        `BLUEPRINT_NOT_FOUND: Action "${domain}/${intent}" was not found in local registry.`,
      );
    }
  } else if (!bp && opts.url) {
    bp = synthesizeBlueprintFromUrl({
      url: opts.url,
      domain: opts.domain,
      intent: opts.intent,
      title: opts.title,
      cwd,
      policyPath: opts.policyPath,
    });
  }

  if (!bp) {
    throw new Error(
      "INVALID_PROMOTE_TARGET: Provide a traceId, blueprint, <domain>/<intent>, or url to promote.",
    );
  }
  if ((await import("../box/stand-in.js")).hasStandIn(bp)) {
    throw new Error(
      `PAGE_HAS_CHANGED: The page of ${bp.id} has changed since this was saved, and a function reads it now on this computer. Functions stay here, and the saved action alone would fail for your team. Learn it again with ${WEBRAIL} learn, then promote it.`,
    );
  }

  const own = opts.registry?.saved(bp.domain, bp.intent);
  const isKnownHere = isPulled || (own !== undefined && doesTheSame(own, bp));

  // Mandatory privacy scrub gate BEFORE touching disk
  let scrubbedBp: Blueprint;
  try {
    const credClean = scrubBlueprintCredentials(bp).blueprint;
    const pciClean = scrubBlueprintPaymentPci(credClean);
    scrubbedBp = sanitizeBlueprint(pciClean);
  } catch (err) {
    throw new Error(
      `PROMOTE_SECRET_REJECTED: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  // Enforce runner.ts strict intent grammar before touching disk (rejects whitespace/unsafe intents)
  if (!SAFE_INTENT_RE.test(scrubbedBp.intent)) {
    throw new Error(
      `INVALID_INTENT: Intent "${scrubbedBp.intent.slice(0, 64)}" must start with a letter or digit and contain only letters, digits, "_", "-", or "." (no whitespace).`,
    );
  }

  const slug = opts.name
    ? assertValidToolSlug(opts.name)
    : buildSuggestedToolSlug(scrubbedBp.domain, scrubbedBp.intent, trace?.request.url ?? opts.url);

  // Enforce strict symlink containment on all project-local promotion destinations BEFORE locking/writing
  const webrailDir = path.resolve(cwd, ".webrail");
  const promoteLockPath = path.join(webrailDir, ".promote.lock");
  const toolPath = path.join(getToolsDir(cwd), `${slug}.json`);
  const lockPath = path.resolve(cwd, "webrail.lock");
  const typesPath = path.resolve(cwd, ".webrail", "generated.d.ts");
  const fixturesDir = path.resolve(cwd, ".webrail", "fixtures");
  const ciTargetPath = path.resolve(cwd, ".github", "workflows", "webrail-check.yml");

  assertPathWithinRoot(webrailDir, cwd);
  assertPathWithinRoot(promoteLockPath, cwd);
  assertPathWithinRoot(toolPath, cwd);
  assertPathWithinRoot(lockPath, cwd);
  assertPathWithinRoot(typesPath, cwd);
  assertPathWithinRoot(fixturesDir, cwd);
  if (opts.withCi) {
    assertPathWithinRoot(ciTargetPath, cwd);
  }

  // Hold a single project-level exclusive lock across the entire read-check-write sequence
  const tx = withExclusiveFileLock(promoteLockPath, () => {
    const existingTools = loadProjectToolsRaw(cwd);
    const existingSame = existingTools.find((t) => t.slug === slug);
    const existingOtherSlugsForSameBp = existingTools.filter(
      (t) => t.blueprintId === scrubbedBp.id && t.slug !== slug,
    );

    // Fail closed if an existing `.webrail/tools/<slug>.json` is unreadable or fails strict schema validation
    let toolFileExistsOnDisk = false;
    try {
      fs.lstatSync(toolPath);
      toolFileExistsOnDisk = true;
    } catch {
      toolFileExistsOnDisk = false;
    }
    if (toolFileExistsOnDisk && !existingSame && !opts.overwrite) {
      throw new Error(
        `TOOL_FILE_CORRUPT: Existing tool file "${slug}.json" is unreadable or failed strict schema validation. Repair/remove it or pass overwrite: true to replace it.`,
      );
    }

    // Reject slug collisions belonging to a DIFFERENT blueprintId unless overwrite: true is explicit!
    if (existingSame && existingSame.blueprintId !== scrubbedBp.id && !opts.overwrite) {
      throw new Error(
        `TOOL_SLUG_CONFLICT: Tool slug "${slug}" already belongs to "${existingSame.blueprintId}". Pass a distinct --name or overwrite: true to replace it.`,
      );
    }

    // Reject silent overwrite when ANY existing tool changes target endpoint, DOM target,
    // or effective actionKind (especially read -> write escalation!) unless overwrite: true is explicit,
    // and NEVER inherit `pinned: true` across such changes!
    const existingTargetOrActionMismatch = Boolean(
      existingSame &&
        existingSame.blueprintId === scrubbedBp.id &&
        isTargetOrActionMismatch(existingSame, scrubbedBp),
    );
    if (existingTargetOrActionMismatch && !opts.overwrite) {
      throw new Error(
        `TOOL_SLUG_CONFLICT: Tool slug "${slug}" ("${existingSame!.blueprintId}") changes target endpoint or actionKind (${existingSame!.actionKind} -> ${getEffectiveActionKind(scrubbedBp)}). Pass a distinct --name or overwrite: true to replace it.`,
      );
    }

    // Enforce canonical 1-slug-per-blueprintId so `.webrail/tools/` and `webrail.lock` stay 1:1!
    if (existingOtherSlugsForSameBp.length > 0 && !opts.overwrite) {
      throw new Error(
        `TOOL_BLUEPRINT_SLUG_CONFLICT: Action "${scrubbedBp.id}" is already promoted under slug "${existingOtherSlugsForSameBp[0]!.slug}". Re-promote using that slug or pass overwrite: true to move/replace it.`,
      );
    }

    // NEVER inherit `pinned: true` from an unrelated action, a retargeted endpoint, or a read -> write escalation
    const sameActionExistingSame =
      existingSame && existingSame.blueprintId === scrubbedBp.id && !existingTargetOrActionMismatch
        ? existingSame
        : undefined;
    const sameActionOtherSlugs = existingOtherSlugsForSameBp.filter(
      (t) => !isTargetOrActionMismatch(t, scrubbedBp),
    );
    const pinned =
      opts.pinMcp !== undefined
        ? opts.pinMcp
        : sameActionExistingSame
          ? (sameActionExistingSame.pinned ?? false)
          : sameActionOtherSlugs.some((t) => t.pinned)
            ? true
            : false;
    const replacedSlugs = new Set<string>([slug, ...existingOtherSlugsForSameBp.map((t) => t.slug)]);
    if (pinned) {
      const otherPinnedCount = existingTools.filter(
        (t) => t.pinned && !replacedSlugs.has(t.slug),
      ).length;
      if (otherPinnedCount >= MAX_PINNED_MCP_TOOLS) {
        throw new Error(
          `MAX_PINNED_TOOLS_REACHED: At most ${MAX_PINNED_MCP_TOOLS} project tools can be pinned to MCP at once to prevent tool-schema bloat. Unpin an existing tool in .webrail/tools/ or omit --pin-mcp.`,
        );
      }
    }

    // Strictly validate ALL existing webrail.lock entries (Zod schema) BEFORE writing ANY files!
    const existingLockActions: Record<string, LockedActionEntry> = {};
    if (fs.existsSync(lockPath)) {
      assertPathWithinRoot(lockPath, cwd);
      const parsedLock = parseLockfileStrict(lockPath);
      for (const [id, entry] of Object.entries(parsedLock.actions)) {
        existingLockActions[id] = entry;
      }
    }

    // Detect cross-ID overwrite so orphaned oldId is pruned from webrail.lock and its managed fixtures retired
    const remainingSiblingTools = existingTools.filter((t) => !replacedSlugs.has(t.slug));
    const replacedDifferentBp =
      existingSame && existingSame.blueprintId !== scrubbedBp.id ? existingSame : undefined;
    const orphanedReplacedBp =
      replacedDifferentBp &&
      !remainingSiblingTools.some((t) => t.blueprintId === replacedDifferentBp.blueprintId)
        ? replacedDifferentBp
        : undefined;

    // Build the exact final project-wide domain & per-domain intent maps BEFORE generating sdkSnippets
    const finalScopeActionIds = new Set<string>([scrubbedBp.id]);
    for (const id of Object.keys(existingLockActions)) {
      if (orphanedReplacedBp && id === orphanedReplacedBp.blueprintId) continue;
      finalScopeActionIds.add(id);
    }
    const { allDomains: projectDomainsForSdk, intentsByDomain: projectIntentsByDomain } =
      collectProjectSdkScope(remainingSiblingTools, finalScopeActionIds);

    const nowIso = new Date().toISOString();
    const sampleUrl = trace?.request.url ?? opts.url ?? scrubbedBp.tier1_http?.urlTemplate;
    const normScrubbedDom = normalizeDomain(scrubbedBp.domain);
    const domainIntentsForSdk =
      projectIntentsByDomain.get(normScrubbedDom) ?? new Set<string>([scrubbedBp.intent]);
    const sdkSnippet = generateTypedSdkSnippet(
      scrubbedBp,
      trace?.request.params,
      sampleUrl,
      projectDomainsForSdk,
      domainIntentsForSdk,
    );
    const toolDef = ProjectToolSchema.parse({
      version: 1,
      slug,
      name: `${scrubbedBp.domain}/${scrubbedBp.intent}`,
      description:
        scrubbedBp.description?.trim() ||
        `Promoted ${scrubbedBp.actionKind} action for ${scrubbedBp.domain} (${scrubbedBp.intent})`,
      pinned,
      promotedAt:
        sameActionExistingSame?.promotedAt ??
        sameActionOtherSlugs[0]?.promotedAt ??
        nowIso,
      updatedAt: nowIso,
      ...(sourceTraceId ? { sourceTraceId, promotedFromTraceId: sourceTraceId } : {}),
      blueprintId: scrubbedBp.id,
      domain: scrubbedBp.domain,
      intent: scrubbedBp.intent,
      actionKind: scrubbedBp.actionKind,
      visibility: scrubbedBp.visibility,
      inputs: scrubbedBp.inputs,
      outputContract: scrubbedBp.outputContract,
      blueprint: scrubbedBp,
      sdkSnippet,
    });

    // Final fail-closed secret/PAN scan on the exact JSON object about to be written
    assertToolDefinitionHasNoSecrets(toolDef);

    // 1. Write `.webrail/tools/<slug>.json` atomically, remove superseded alternate slugs,
    // and refresh sibling `.webrail/tools/*.json` sdkSnippets on domain/intent collisions
    writeAtomicText(toolPath, JSON.stringify(toolDef, null, 2) + "\n", 0o644, cwd);
    for (const oldTool of existingOtherSlugsForSameBp) {
      const oldPath = path.join(getToolsDir(cwd), `${oldTool.slug}.json`);
      try {
        assertPathWithinRoot(oldPath, cwd);
        fs.rmSync(oldPath, { force: true });
      } catch {
        // ignore removal errors on already-absent file
      }
    }
    for (const sib of remainingSiblingTools) {
      const refreshedSnippet = computeLiveSdkSnippet(
        sib,
        projectDomainsForSdk,
        projectIntentsByDomain,
      );
      if (sib.sdkSnippet !== refreshedSnippet) {
        const updatedSib = ProjectToolSchema.parse({
          ...sib,
          sdkSnippet: refreshedSnippet,
        });
        assertToolDefinitionHasNoSecrets(updatedSib);
        const sibPath = path.join(getToolsDir(cwd), `${sib.slug}.json`);
        writeAtomicText(sibPath, JSON.stringify(updatedSib, null, 2) + "\n", 0o644, cwd);
      }
    }

    // 2. Preserve unrelated existing webrail.lock entries verbatim while pruning orphaned cross-ID overwrites
    const allToolsNow = loadProjectToolsRaw(cwd);
    const toolById = new Map<string, Blueprint>();
    for (const t of allToolsNow) {
      toolById.set(t.blueprint.id, t.blueprint);
    }
    toolById.set(scrubbedBp.id, scrubbedBp);

    const newEntryLock = generateLockfile([scrubbedBp]);
    const finalActions: Record<string, LockedActionEntry> = {};

    // Preserve unrelated existing lockfile entries verbatim (excluding orphaned replaced blueprintId)
    for (const [id, entry] of Object.entries(existingLockActions)) {
      if (id === scrubbedBp.id) continue;
      if (orphanedReplacedBp && id === orphanedReplacedBp.blueprintId) continue;
      finalActions[id] = entry;
    }
    // Add any project tool not already in existingLockActions
    for (const [id, toolBp] of toolById.entries()) {
      if (id === scrubbedBp.id) continue;
      if (!Object.prototype.hasOwnProperty.call(finalActions, id)) {
        const single = generateLockfile([toolBp]);
        if (single.actions[id]) {
          finalActions[id] = single.actions[id]!;
        }
      }
    }
    // Write newly promoted action's lock entry
    if (newEntryLock.actions[scrubbedBp.id]) {
      finalActions[scrubbedBp.id] = newEntryLock.actions[scrubbedBp.id]!;
    }

    const sortedActions = Object.fromEntries(
      Object.entries(finalActions).sort(([a], [b]) => a.localeCompare(b)),
    );
    const lock: WebRailLockfile = {
      lockfileVersion: 1,
      generatedAt: nowIso,
      actions: sortedActions,
    };
    writeAtomicText(lockPath, JSON.stringify(lock, null, 2) + "\n", 0o644, cwd);

    // 3. Regenerate `.webrail/generated.d.ts` atomically covering ALL locked entries
    const codegenBlueprints: Blueprint[] = [];
    const lockedFallbacks: Record<string, LockedActionEntry> = {};
    for (const [id, entry] of Object.entries(sortedActions)) {
      if (id === scrubbedBp.id) {
        codegenBlueprints.push(scrubbedBp);
        continue;
      }
      const localToolBp = toolById.get(id);
      if (
        localToolBp &&
        localToolBp.version === entry.version &&
        computeContractHash(localToolBp) === entry.contractHash
      ) {
        codegenBlueprints.push(localToolBp);
        continue;
      }
      const slash = id.indexOf("/");
      const regBp =
        slash > 0 ? opts.registry?.get(id.slice(0, slash), id.slice(slash + 1)) : null;
      if (
        regBp &&
        regBp.version === entry.version &&
        computeContractHash(regBp) === entry.contractHash
      ) {
        codegenBlueprints.push(regBp);
        continue;
      }
      lockedFallbacks[id] = entry;
    }
    writeCodegenTypes(typesPath, codegenBlueprints, lockedFallbacks);

    // Whoever puts something of their own into the project has agreed to it, as it can be read from there. What came with the
    // folder, or from somebody's trace of a run, is asked about like every other file, unless the person types this themself.
    const kept = loadProjectTool(slug, cwd);
    if (kept && (opts.isByPerson || isKnownHere)) agreeTo(kept.blueprint);

    // 4. Keep promotion strictly project-local unless explicit `saveToRegistry: true` is passed
    if (opts.saveToRegistry === true && opts.registry) {
      try {
        opts.registry.save(scrubbedBp);
      } catch {
        // ignore read-only registry dir
      }
    }

    // 5. If promoted trace came from ~/.webrail/traces (pre-marker dir), migrate a copy into.webrail/traces
    if (trace && !opts.tracesDir) {
      const projectTraceFile = path.join(cwd, ".webrail", "traces", `${trace.traceId}.json`);
      if (!fs.existsSync(projectTraceFile)) {
        try {
          saveFlightTrace(trace, { cwd });
        } catch {
          // non-fatal trace migration
        }
      }
    }

    // 6. Optional scrubbed 0ms offline fixture using ONLY real captured items
    //    (NEVER title-only fallback or invented required inputs), sliced to <= fixtureLimit,
    //    and ALWAYS retiring obsolete promotion-owned fixtures on ALL update/skip/write/overwrite paths!
    let fixturePath: string | undefined;
    let fixtureSkippedReason: string | undefined;
    const vcrStore = new VcrFixtureStore(fixturesDir);
    if (orphanedReplacedBp) {
      vcrStore.removeManagedForAction(orphanedReplacedBp.domain, orphanedReplacedBp.intent);
    }
    const shouldSaveFixture = opts.saveFixture !== false && scrubbedBp.actionKind === "read";
    if (shouldSaveFixture) {
      const candidateItems: ExtractedItem[] =
        opts.sampleItems && opts.sampleItems.length > 0
          ? opts.sampleItems
          : trace
            ? extractItemsFromTrace(trace)
            : [];

      const neededMin = Math.max(1, Math.min(scrubbedBp.outputContract.minItems ?? 1, 10));
      const fixtureLimit = Math.max(neededMin, Math.min(candidateItems.length || neededMin, 10));
      // Slice saved fixture items to <= fixtureLimit BEFORE saving so replay returns <= limit!
      const boundedItems = candidateItems.slice(0, fixtureLimit);
      const contractCheck =
        boundedItems.length > 0
          ? verifyOutput(boundedItems, scrubbedBp.outputContract, fixtureLimit)
          : { valid: false, reason: "No captured items available." };

      if (contractCheck.valid) {
        const fixtureParams = buildReplayCompatibleFixtureParams(
          scrubbedBp,
          trace?.request.params,
          fixtureLimit,
        );
        if (fixtureParams) {
          assertPathWithinRoot(fixturesDir, cwd);
          fixturePath = vcrStore.save(
            scrubbedBp.domain,
            scrubbedBp.intent,
            fixtureParams,
            fixtureLimit,
            {
              blueprintId: scrubbedBp.id,
              version: scrubbedBp.version,
              actionKind: scrubbedBp.actionKind,
              managedBy: "promote",
              items: boundedItems,
            },
          );
          // Retire any obsolete promotion-owned fixtures (e.g. old v1 different limit/params)
          vcrStore.removeManagedForAction(scrubbedBp.domain, scrubbedBp.intent, fixturePath);
        } else {
          vcrStore.removeManagedForAction(scrubbedBp.domain, scrubbedBp.intent);
          fixtureSkippedReason = "Could not build replay-compatible parameters for fixture.";
        }
      } else {
        vcrStore.removeManagedForAction(scrubbedBp.domain, scrubbedBp.intent);
        fixtureSkippedReason =
          "Skipped offline fixture: no genuine contract-valid captured items were available (run `webrail snapshot` to record a real response).";
      }
    } else if (scrubbedBp.actionKind === "write") {
      // Retire stale promotion-owned read fixtures if an action converted to write
      vcrStore.removeManagedForAction(scrubbedBp.domain, scrubbedBp.intent);
      fixtureSkippedReason = "Write actions do not generate offline read replay fixtures.";
    } else {
      // Retire stale promotion-owned fixtures when updating with --no-fixture
      vcrStore.removeManagedForAction(scrubbedBp.domain, scrubbedBp.intent);
      fixtureSkippedReason = "Fixture generation disabled (--no-fixture).";
    }

    // 7. Optional GitHub Actions 0ms CI workflow (`--with-ci`)
    //    NEVER emit a broken offline CI workflow unless at least one locked action has a contract-valid matching fixture!
    let ciWorkflowPath: string | undefined;
    let ciWorkflowCreated: boolean | undefined;
    let ciSkippedReason: string | undefined;
    if (opts.withCi) {
      const hasValidLockedFixture =
        fs.existsSync(fixturesDir) &&
        hasAnyValidLockedFixture(sortedActions, toolById, vcrStore, opts.registry);
      if (!hasValidLockedFixture) {
        ciWorkflowCreated = false;
        ciSkippedReason =
          "Skipped .github/workflows/webrail-check.yml: no valid offline replay fixtures exist for any locked action yet (action is write-only, --no-fixture was set, or no real items were captured). Run `webrail snapshot <domain> <intent>` before enabling offline CI.";
      } else {
        ciWorkflowPath = ciTargetPath;
        if (!fs.existsSync(ciWorkflowPath) || opts.forceCi) {
          writeAtomicText(ciWorkflowPath, generateGithubActionsWorkflow(), 0o644, cwd);
          ciWorkflowCreated = true;
        } else {
          ciWorkflowCreated = false;
        }
      }
    }

    const allToolsAfter = loadProjectToolsRaw(cwd);
    const pinnedCount = allToolsAfter.filter((t) => t.pinned).length;

    return {
      toolDef,
      sdkSnippet,
      fixturePath,
      fixtureSkippedReason,
      ciWorkflowPath,
      ciWorkflowCreated,
      ciSkippedReason,
      totalLocked: Object.keys(lock.actions).length,
      pinnedCount,
    };
  });

  // 8. Optional explicit public share (`--share-public`), outside file lock (network I/O)
  let publicShare: ShareBlueprintPublicResult | undefined;
  if (opts.sharePublic) {
    publicShare = await shareBlueprintPublic(scrubbedBp, {
      ...opts.sharePublicOpts,
      offline: opts.offline ?? opts.sharePublicOpts?.offline,
    });
  }

  return {
    ok: true,
    slug,
    tool: tx.toolDef,
    toolPath,
    lockPath,
    typesPath,
    ...(tx.fixturePath ? { fixturePath: tx.fixturePath } : {}),
    ...(tx.fixtureSkippedReason ? { fixtureSkippedReason: tx.fixtureSkippedReason } : {}),
    ...(tx.ciWorkflowPath ? { ciWorkflowPath: tx.ciWorkflowPath, ciWorkflowCreated: tx.ciWorkflowCreated } : {}),
    ...(tx.ciSkippedReason ? { ciSkippedReason: tx.ciSkippedReason } : {}),
    totalLocked: tx.totalLocked,
    pinnedCount: tx.pinnedCount,
    sdkSnippet: tx.sdkSnippet,
    ...(publicShare ? { publicShare } : {}),
  };
}

/**
 * Commits a live CLI auto-captured fixture + obsolete fixture retirement + optional offline CI
 * atomically under `.webrail/.promote.lock` ONLY after verifying the on-disk promoted tool
 * still matches the exact promoted version and contractHash.
 */
export function commitPromotedAutoCaptureFixture(opts: {
  slug: string;
  promotedBlueprint: Blueprint;
  sampleParams: Record<string, string | number | boolean>;
  limit: number;
  items: ExtractedItem[];
  postActionVerified?: boolean;
  checkoutHandoffUrl?: string;
  withCi?: boolean;
  forceCi?: boolean;
  cwd?: string;
  registry?: BlueprintRegistry;
}): {
  committed: boolean;
  fixturePath?: string;
  ciWorkflowPath?: string;
  ciWorkflowCreated?: boolean;
  ciSkippedReason?: string;
} {
  const resolvedCwd = path.resolve(opts.cwd ?? process.cwd());
  const webrailDir = path.resolve(resolvedCwd, ".webrail");
  const promoteLockPath = path.join(webrailDir, ".promote.lock");
  const fixturesDir = path.resolve(resolvedCwd, ".webrail", "fixtures");
  const lockPath = path.resolve(resolvedCwd, "webrail.lock");
  const ciTargetPath = path.resolve(resolvedCwd, ".github", "workflows", "webrail-check.yml");
  assertPathWithinRoot(webrailDir, resolvedCwd);
  assertPathWithinRoot(promoteLockPath, resolvedCwd);
  assertPathWithinRoot(fixturesDir, resolvedCwd);
  assertPathWithinRoot(lockPath, resolvedCwd);
  if (opts.withCi) {
    assertPathWithinRoot(ciTargetPath, resolvedCwd);
  }
  const expectedHash = computeContractHash(opts.promotedBlueprint);
  return withExclusiveFileLock(promoteLockPath, () => {
    const currentTool = loadProjectTool(opts.slug, resolvedCwd);
    if (
      !currentTool ||
      currentTool.blueprintId !== opts.promotedBlueprint.id ||
      currentTool.blueprint.version !== opts.promotedBlueprint.version ||
      computeContractHash(currentTool.blueprint) !== expectedHash
    ) {
      return { committed: false };
    }
    const boundedItems = opts.items.slice(0, opts.limit);
    if (
      boundedItems.length === 0 ||
      !verifyOutput(boundedItems, currentTool.blueprint.outputContract, opts.limit).valid
    ) {
      return { committed: false };
    }
    const fixtureParams = buildReplayCompatibleFixtureParams(
      currentTool.blueprint,
      opts.sampleParams,
      opts.limit,
    );
    if (!fixtureParams) {
      return { committed: false };
    }
    const vcrStore = new VcrFixtureStore(fixturesDir);
    const savedPath = vcrStore.save(
      currentTool.domain,
      currentTool.intent,
      fixtureParams,
      opts.limit,
      {
        blueprintId: currentTool.blueprintId,
        version: currentTool.blueprint.version,
        actionKind: currentTool.actionKind,
        managedBy: "promote",
        postActionVerified: opts.postActionVerified,
        checkoutHandoffUrl: opts.checkoutHandoffUrl,
        items: boundedItems,
      },
    );
    const onDisk = vcrStore.load(
      currentTool.domain,
      currentTool.intent,
      fixtureParams,
      opts.limit,
    );
    if (
      !onDisk ||
      !Array.isArray(onDisk.items) ||
      onDisk.items.length === 0 ||
      (onDisk.version !== undefined && onDisk.version !== currentTool.blueprint.version) ||
      !verifyOutput(onDisk.items, currentTool.blueprint.outputContract, onDisk.limit || opts.limit)
        .valid
    ) {
      return { committed: false };
    }
    vcrStore.removeManagedForAction(currentTool.domain, currentTool.intent, savedPath);

    let ciWorkflowPath: string | undefined;
    let ciWorkflowCreated: boolean | undefined;
    let ciSkippedReason: string | undefined;
    if (opts.withCi) {
      const toolsNow = loadProjectToolsRaw(resolvedCwd);
      const toolById = new Map<string, Blueprint>();
      for (const t of toolsNow) toolById.set(t.blueprint.id, t.blueprint);
      let hasValid = false;
      if (fs.existsSync(lockPath)) {
        const parsedLock = parseLockfileStrict(lockPath);
        hasValid = hasAnyValidLockedFixture(
          parsedLock.actions,
          toolById,
          vcrStore,
          opts.registry,
        );
      }
      if (!hasValid) {
        ciWorkflowCreated = false;
        ciSkippedReason =
          "Skipped .github/workflows/webrail-check.yml: no valid offline replay fixtures exist for any locked action yet.";
      } else {
        ciWorkflowPath = ciTargetPath;
        if (!fs.existsSync(ciTargetPath) || opts.forceCi) {
          writeAtomicText(ciTargetPath, generateGithubActionsWorkflow(), 0o644, resolvedCwd);
          ciWorkflowCreated = true;
        } else {
          ciWorkflowCreated = false;
        }
      }
    }
    return {
      committed: true,
      fixturePath: savedPath,
      ...(ciWorkflowPath ? { ciWorkflowPath, ciWorkflowCreated } : {}),
      ...(ciSkippedReason ? { ciSkippedReason } : {}),
    };
  });
}

/**
 * Writes `.github/workflows/webrail-check.yml` atomically under `.webrail/.promote.lock`
 * without rewriting `.webrail/tools/*.json` or retiring fixtures,
 * gated strictly on at least one contract-valid locked offline fixture.
 */
export function writePromoteCiWorkflow(
  cwd = process.cwd(),
  forceCi = false,
  registry?: BlueprintRegistry,
): { ciWorkflowPath?: string; ciWorkflowCreated: boolean; ciSkippedReason?: string } {
  const resolvedCwd = path.resolve(cwd);
  const webrailDir = path.resolve(resolvedCwd, ".webrail");
  const promoteLockPath = path.join(webrailDir, ".promote.lock");
  const lockPath = path.resolve(resolvedCwd, "webrail.lock");
  const fixturesDir = path.resolve(resolvedCwd, ".webrail", "fixtures");
  const ciTargetPath = path.resolve(resolvedCwd, ".github", "workflows", "webrail-check.yml");
  assertPathWithinRoot(webrailDir, resolvedCwd);
  assertPathWithinRoot(promoteLockPath, resolvedCwd);
  assertPathWithinRoot(lockPath, resolvedCwd);
  assertPathWithinRoot(fixturesDir, resolvedCwd);
  assertPathWithinRoot(ciTargetPath, resolvedCwd);
  return withExclusiveFileLock(promoteLockPath, () => {
    if (!fs.existsSync(lockPath) || !fs.existsSync(fixturesDir)) {
      return {
        ciWorkflowCreated: false,
        ciSkippedReason:
          "Skipped .github/workflows/webrail-check.yml: no valid offline replay fixtures exist for any locked action yet.",
      };
    }
    const parsedLock = parseLockfileStrict(lockPath);
    const tools = loadProjectToolsRaw(resolvedCwd);
    const toolById = new Map<string, Blueprint>();
    for (const t of tools) toolById.set(t.blueprint.id, t.blueprint);
    const vcrStore = new VcrFixtureStore(fixturesDir);
    if (!hasAnyValidLockedFixture(parsedLock.actions, toolById, vcrStore, registry)) {
      return {
        ciWorkflowCreated: false,
        ciSkippedReason:
          "Skipped .github/workflows/webrail-check.yml: no valid offline replay fixtures exist for any locked action yet.",
      };
    }
    if (!fs.existsSync(ciTargetPath) || forceCi) {
      writeAtomicText(ciTargetPath, generateGithubActionsWorkflow(), 0o644, resolvedCwd);
      return { ciWorkflowPath: ciTargetPath, ciWorkflowCreated: true };
    }
    return { ciWorkflowPath: ciTargetPath, ciWorkflowCreated: false };
  });
}

/**
 * Returns a complete, read-only summary of promoted project assets for CLI/Studio display.
 */
export function getProjectAssetStatus(cwd = process.cwd()): ProjectAssetStatus {
  const resolvedCwd = path.resolve(cwd);
  const lockPath = path.join(resolvedCwd, "webrail.lock");
  const typesPath = path.join(resolvedCwd, ".webrail", "generated.d.ts");
  const ciPath = path.join(resolvedCwd, ".github", "workflows", "webrail-check.yml");
  const fixturesDir = path.join(resolvedCwd, ".webrail", "fixtures");

  let lockActions: Record<string, LockedActionEntry> = {};
  const lockExists = fs.existsSync(lockPath);
  if (lockExists) {
    try {
      const parsed = JSON.parse(fs.readFileSync(lockPath, "utf-8")) as WebRailLockfile;
      if (parsed && parsed.actions && typeof parsed.actions === "object") {
        lockActions = parsed.actions;
      }
    } catch {
      lockActions = {};
    }
  }

  let fixturesCount = 0;
  if (fs.existsSync(fixturesDir)) {
    try {
      fixturesCount = fs
        .readdirSync(fixturesDir)
        .filter((f) => f.endsWith(".json")).length;
    } catch {
      fixturesCount = 0;
    }
  }

  const rawTools = loadProjectToolsRaw(resolvedCwd);
  const { allDomains, intentsByDomain } = collectProjectSdkScope(
    rawTools,
    Object.keys(lockActions),
  );
  const summaries: ProjectToolSummary[] = rawTools.map((t) => ({
    slug: t.slug,
    name: t.name,
    description: t.description,
    pinned: t.pinned,
    domain: t.domain,
    intent: t.intent,
    blueprintId: t.blueprintId,
    actionKind: t.actionKind,
    visibility: t.visibility,
    promotedAt: t.promotedAt,
    ...(t.sourceTraceId ? { sourceTraceId: t.sourceTraceId } : {}),
    sdkSnippet: computeLiveSdkSnippet(t, allDomains, intentsByDomain),
  }));

  return {
    projectName: path.basename(resolvedCwd) || "project",
    cwd: resolvedCwd,
    lockfile: {
      exists: lockExists,
      path: lockPath,
      actionCount: Object.keys(lockActions).length,
      actions: lockActions,
    },
    typesFile: {
      exists: fs.existsSync(typesPath),
      path: typesPath,
    },
    ciWorkflow: {
      exists: fs.existsSync(ciPath),
      path: ciPath,
    },
    fixtures: {
      count: fixturesCount,
      dir: fixturesDir,
    },
    tools: summaries,
    pinnedCount: rawTools.filter((t) => t.pinned).length,
  };
}
