import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { domainToASCII } from "node:url";
import { z } from "zod";
import { withExclusiveFileLock } from "../config/user-config.js";
import type { WritePolicyConfig } from "../engine/write-guard.js";
import {
  FORBIDDEN_HEADERS,
  detectPlaintextSecretOrCard,
  isPaymentCardText,
  isPaymentPciParamKey,
  isSensitiveParamKey,
  isSensitiveSecretValue,
} from "../schema/blueprint.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";

const PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const POLICY_INLINE_SECRET_RE =
  /(?:\bbearer\s+[a-zA-Z0-9._~+/=-]{8,}|\b(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key)\s*[:=]|\bsk_(?:live|test)_[a-zA-Z0-9_-]{6,}|\bsk-(?:ant|proj)-[a-zA-Z0-9_-]{8,}|\bgh[pousr]_[a-zA-Z0-9_-]{10,}|\bAKIA[0-9A-Z]{16}\b|\bwr_(?:live|test)_[a-zA-Z0-9_-]{6,}|\bwrs_[a-zA-Z0-9_-]{8,}|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/i;

const POLICY_FORBIDDEN_KEY_RE =
  /^(?:secret|secrets|token|tokens|password|passwd|pwd|cookie|cookies|authorization|api_?key|apikey|bearer|private_?key|client_?secret|access_?token|refresh_?token|session_?token|session_?id|credentials?|card_?number|cvv|cvc|pan)$/i;

export const DomainPolicyRuleSchema = z
  .object({
    allowRead: z.boolean().optional(),
    allowWrite: z.boolean().optional(),
    maxWriteUsd: z.number().finite().min(0).max(10_000_000).optional(),
    requireWatchInBrowserAboveUsd: z.number().finite().min(0).max(10_000_000).optional(),
    requireIdempotencyKey: z.boolean().optional(),
    maxWritesPerDay: z.number().int().min(0).max(100_000).optional(),
    maxAmountUsdPerDay: z.number().finite().min(0).max(10_000_000).optional(),
  })
  .strict();

export const PolicyDefaultsSchema = z
  .object({
    allowRead: z.boolean().default(true),
    allowWrite: z.boolean().default(true),
    requireIdempotencyKeyForWrites: z.boolean().default(false),
    maxWriteUsd: z.number().finite().min(0).max(10_000_000).optional(),
    requireWatchInBrowserAboveUsd: z.number().finite().min(0).max(10_000_000).optional(),
    maxWritesPerDay: z.number().int().min(0).max(100_000).optional(),
    maxAmountUsdPerDay: z.number().finite().min(0).max(10_000_000).optional(),
  })
  .strict();

export const WebRailPolicySchema = z
  .object({
    version: z.literal(1).default(1),
    mode: z.enum(["enforce", "audit"]).default("enforce"),
    /** Immutable: Zero-PCI card blocking cannot be disabled in policy. */
    zeroPci: z.literal(true).default(true),
    defaults: PolicyDefaultsSchema.default({
      allowRead: true,
      allowWrite: true,
      requireIdempotencyKeyForWrites: false,
    }),
    allowDomains: z.array(z.string().min(1).max(253)).max(500).default([]),
    denyDomains: z.array(z.string().min(1).max(253)).max(500).default([]),
    allowReadDomains: z.array(z.string().min(1).max(253)).max(500).optional(),
    denyReadDomains: z.array(z.string().min(1).max(253)).max(500).optional(),
    allowWriteDomains: z.array(z.string().min(1).max(253)).max(500).optional(),
    denyWriteDomains: z.array(z.string().min(1).max(253)).max(500).optional(),
    domains: z.record(z.string().min(1).max(253), DomainPolicyRuleSchema).default({}),
  })
  .strict();

export type DomainPolicyRule = z.infer<typeof DomainPolicyRuleSchema>;
export type WebRailPolicy = z.infer<typeof WebRailPolicySchema>;
export type WebRailPolicyInput = z.input<typeof WebRailPolicySchema>;

export const DEFAULT_POLICY: WebRailPolicy = Object.freeze({
  version: 1 as const,
  mode: "enforce" as const,
  zeroPci: true as const,
  defaults: Object.freeze({
    allowRead: true,
    allowWrite: true,
    requireIdempotencyKeyForWrites: false,
  }),
  allowDomains: [],
  denyDomains: [],
  domains: {},
});

export interface LoadedPolicy {
  policy: WebRailPolicy;
  source: "env" | "project" | "default";
  policyPath: string | null;
  exists: boolean;
}

export interface PolicyEvaluationInput {
  domain: string;
  actionKind: "read" | "write";
  amountUsd?: number;
  idempotencyKey?: string;
  dryRun?: boolean;
  humanApproved?: boolean;
  watchInBrowser?: boolean;
  autoSubmit?: boolean;
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  decision: "allow" | "deny" | "require_watch";
  /** Original rule decision before audit mode downgrade (set when policy.mode === "audit" and a rule fired). */
  wouldDecision?: "allow" | "deny" | "require_watch";
  enforced: boolean;
  policySource: "env" | "project" | "default";
  policyMode: "enforce" | "audit";
  matchedRule?: string;
  code?: string;
  reason?: string;
  requiresWatchInBrowser?: boolean;
  /** Recorded watch/approval context from policy evaluation so deterministic replay avoids false drift. */
  watchInBrowser?: boolean;
  humanApproved?: boolean;
  autoSubmit?: boolean;
  writePolicyBridge?: WritePolicyConfig;
  effectiveLimits: {
    allowRead: boolean;
    allowWrite: boolean;
    requireIdempotencyKey: boolean;
    maxWriteUsd?: number;
    requireWatchInBrowserAboveUsd?: number;
    maxWritesPerDay?: number;
    maxAmountUsdPerDay?: number;
  };
}

export function createStarterPolicy(opts?: { mode?: "enforce" | "audit" }): WebRailPolicy {
  return {
    version: 1,
    mode: opts?.mode === "audit" ? "audit" : "enforce",
    zeroPci: true,
    defaults: {
      allowRead: true,
      allowWrite: true,
      requireIdempotencyKeyForWrites: true,
      requireWatchInBrowserAboveUsd: 500,
      maxWriteUsd: 5000,
      maxWritesPerDay: 50,
    },
    allowDomains: [],
    denyDomains: [],
    domains: {},
  };
}

export function formatDefaultPolicy(opts?: { mode?: "enforce" | "audit" }): string {
  return JSON.stringify(createStarterPolicy(opts), null, 2) + "\n";
}

function resolveCanonicalPath(rawPath: string): string {
  const resolved = path.resolve(rawPath);
  const missingSegments: string[] = [];
  let cursor = resolved;
  while (true) {
    try {
      const real = fs.realpathSync(cursor);
      return missingSegments.length > 0
        ? path.join(real, ...missingSegments.reverse())
        : real;
    } catch {
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return resolved;
      }
      missingSegments.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

function isWithinCanonicalRoot(candidate: string, realRoot: string): boolean {
  const prefix = realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`;
  return candidate === realRoot || candidate.startsWith(prefix);
}

/**
 * Refuses operating on a direct symbolic link (e.g. before chmodSync / read / atomic replace).
 */
export function assertNotSymlink(filePath: string): void {
  const resolved = path.resolve(filePath);
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink()) {
      throw new Error(
        `SYMLINK_ESCAPE_BLOCKED: Refusing to operate on symbolic link "${resolved}".`,
      );
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return;
    throw err;
  }
}

/**
 * Verifies that `targetPath` stays strictly inside `rootDir` even after resolving
 * existing symbolic links along every component from `rootDir` to `targetPath`.
 */
export function assertPathWithinRoot(
  targetPath: string,
  rootDir: string,
  opts?: { rejectTargetSymlink?: boolean },
): string {
  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(targetPath);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(
      `SYMLINK_ESCAPE_BLOCKED: Path "${resolvedTarget}" escapes root "${resolvedRoot}".`,
    );
  }

  const realRoot = resolveCanonicalPath(resolvedRoot);
  const segments = rel ? rel.split(path.sep).filter(Boolean) : [];
  let cur = realRoot;
  for (let i = 0; i < segments.length; i++) {
    cur = path.join(cur, segments[i]!);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") break;
      throw err;
    }
    if (st.isSymbolicLink()) {
      const isFinal = i === segments.length - 1;
      if (isFinal && opts?.rejectTargetSymlink !== false) {
        throw new Error(
          `SYMLINK_ESCAPE_BLOCKED: Refusing to follow symbolic link at "${resolvedTarget}".`,
        );
      }
      let linkTargetReal: string;
      try {
        linkTargetReal = fs.realpathSync(cur);
      } catch {
        try {
          const rawLink = fs.readlinkSync(cur);
          linkTargetReal = resolveCanonicalPath(path.resolve(path.dirname(cur), rawLink));
        } catch {
          throw new Error(
            `SYMLINK_ESCAPE_BLOCKED: Unresolvable symbolic link at "${cur}".`,
          );
        }
      }
      if (!isWithinCanonicalRoot(linkTargetReal, realRoot)) {
        throw new Error(
          `SYMLINK_ESCAPE_BLOCKED: Symbolic link "${cur}" escapes project root "${realRoot}".`,
        );
      }
    }
  }

  const canonicalTarget = resolveCanonicalPath(resolvedTarget);
  if (!isWithinCanonicalRoot(canonicalTarget, realRoot)) {
    throw new Error(
      `SYMLINK_ESCAPE_BLOCKED: Resolved path "${canonicalTarget}" escapes project root "${realRoot}".`,
    );
  }
  return resolvedTarget;
}

export function normalizePolicyHost(raw: string, stripWww = true): string {
  let clean = String(raw ?? "").trim();
  if (!clean || /[\x00-\x1f\x7f\s\\]/.test(clean)) return "";
  if (clean.startsWith("//")) return "";

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(clean)) {
    let parsed: URL;
    try {
      parsed = new URL(clean);
    } catch {
      return "";
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    clean = parsed.hostname;
  } else {
    clean = clean.split("/")[0]!.split("?")[0]!.split("#")[0]!;
    if (!clean) return "";
    // Strip userinfo@ even on raw strings (always take authority after last @)
    if (clean.includes("@")) {
      clean = clean.slice(clean.lastIndexOf("@") + 1);
      if (!clean) return "";
    }
    if (clean.startsWith("[")) {
      const m = clean.match(/^\[([^\]]+)\](?::(\d+))?$/);
      if (!m) return "";
      const inner = m[1]!;
      if (!net.isIPv6(inner)) return "";
      clean = inner;
    } else if (net.isIPv6(clean)) {
      // Bare IPv6 literal without brackets
    } else {
      clean = clean.replace(/:\d+$/, "");
      if (clean.includes(":")) return "";
    }
  }

  if (clean.startsWith("[") && clean.endsWith("]")) {
    const inner = clean.slice(1, -1);
    if (!net.isIPv6(inner)) return "";
    clean = inner;
  }

  clean = clean.replace(/\.+$/, "").toLowerCase();
  if (!clean) return "";

  if (!net.isIP(clean)) {
    const ascii = domainToASCII(clean);
    if (!ascii) return "";
    const lowerAscii = ascii.replace(/\.+$/, "").toLowerCase();
    if (
      !lowerAscii ||
      lowerAscii.length > 253 ||
      lowerAscii.startsWith(".") ||
      lowerAscii.includes("..") ||
      !/^[a-z0-9.-]+$/.test(lowerAscii)
    ) {
      return "";
    }
    clean = lowerAscii;
  }

  if (stripWww && clean.startsWith("www.") && clean.length > 4) {
    clean = clean.slice(4);
  }
  return clean;
}

function isValidDomainPattern(rawPattern: string): boolean {
  const trimmed = String(rawPattern ?? "").trim();
  if (!trimmed || trimmed.length > 253) return false;
  if (trimmed === "*") return true;
  if (
    trimmed.includes("://") ||
    trimmed.includes("/") ||
    trimmed.includes("?") ||
    trimmed.includes("#") ||
    trimmed.includes("\\") ||
    trimmed.includes("@") ||
    /[\x00-\x1f\x7f\s]/.test(trimmed)
  ) {
    return false;
  }
  if (trimmed.startsWith("*.")) {
    const rest = trimmed.slice(2);
    if (!rest || rest.includes("*") || rest.includes(":")) return false;
    return normalizePolicyHost(rest, false) !== "";
  }
  if (trimmed.includes("*")) return false;
  if (trimmed.includes(":") && !net.isIPv6(trimmed.replace(/^\[|\]$/g, ""))) {
    return false;
  }
  return normalizePolicyHost(trimmed, false) !== "";
}

/**
 * Matches a target domain against a policy pattern (`exact.example.com`, `*.example.com`, or `*`).
 * Case-insensitive, punycode-aware, trailing-dot safe, preserves `*.www.example.com`,
 * and never suffers suffix collisions like `evilexample.com`.
 */
export function matchPolicyDomain(targetDomain: string, pattern: string): boolean {
  const exactTarget = normalizePolicyHost(targetDomain, false);
  if (!exactTarget) return false;
  const canonTarget = normalizePolicyHost(targetDomain, true);
  const rawPattern = String(pattern ?? "").trim();
  if (!rawPattern) return false;
  if (rawPattern === "*") return true;
  if (rawPattern.startsWith("*.")) {
    const rest = rawPattern.slice(2);
    if (!rest || rest.includes("*")) return false;
    // Do NOT strip www. from wildcard base so `*.www.example.com` never collapses into `*.example.com`!
    const base = normalizePolicyHost(rest, false);
    if (!base) return false;
    return exactTarget === base || exactTarget.endsWith(`.${base}`);
  }
  if (rawPattern.includes("*")) return false;
  const lowerRaw = rawPattern.toLowerCase();
  if (lowerRaw.startsWith("www.")) {
    const exactPat = normalizePolicyHost(rawPattern, false);
    if (!exactPat) return false;
    return exactTarget === exactPat;
  }
  const cleanPattern = normalizePolicyHost(rawPattern, true);
  if (!cleanPattern) return false;
  return canonTarget === cleanPattern;
}

const DOLLAR_SPEND_KEYS = new Set([
  "amount",
  "amount_usd",
  "amountusd",
  "total",
  "total_usd",
  "totalusd",
  "subtotal",
  "sub_total",
  "order_total",
  "ordertotal",
  "grand_total",
  "grandtotal",
  "price",
  "price_usd",
  "priceusd",
  "unit_price",
  "unitprice",
  "usd",
  "cost",
  "cost_usd",
  "budget",
  "budget_usd",
  "payment",
  "payment_amount",
  "invoice_amount",
  "invoice_total",
  "charge",
  "charge_amount",
  "spend",
  "spend_usd",
  "value_usd",
  "max_price",
  "max_amount",
]);

const CENTS_SPEND_KEYS = new Set([
  "amount_cents",
  "amountcents",
  "cents",
  "total_cents",
  "totalcents",
  "price_cents",
  "pricecents",
  "subtotal_cents",
  "unit_amount",
  "unit_amount_cents",
]);

const UNIT_PRICE_KEYS = new Set([
  "price",
  "price_usd",
  "priceusd",
  "unit_price",
  "unitprice",
  "unit_amount",
  "unit_amount_cents",
]);

const QUANTITY_KEYS = new Set(["quantity", "qty", "count"]);

function normalizeSpendKey(rawKey: string): string {
  return rawKey
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^a-zA-Z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

function parseMonetaryScalar(raw: unknown): number | "invalid" | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw < 0) return "invalid";
    return raw;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return undefined;
    // Explicitly reject negative or parenthesized-negative accounting amounts
    if (/^\(.*\)$/.test(trimmed) || /(?:^|[\s$€£])-\s*\d/.test(trimmed) || trimmed.startsWith("-")) {
      return "invalid";
    }
    // Strip currency codes/symbols and thousands separators cleanly
    let cleaned = trimmed
      .replace(/^(?:us\$|usd|eur|gbp|cad|aud|\$|€|£)\s*/i, "")
      .replace(/\s*(?:us\$|usd|eur|gbp|cad|aud|\$|€|£)$/i, "")
      .replace(/,/g, "")
      .trim();
    if (!cleaned || !/^(?:\d+(?:\.\d+)?|\.\d+)(?:e[+-]?\d+)?$/i.test(cleaned)) {
      return "invalid";
    }
    const parsed = Number(cleaned);
    if (!Number.isFinite(parsed) || parsed < 0) return "invalid";
    return parsed;
  }
  return "invalid";
}

/**
 * Shared fail-closed spend extractor for CLI, MCP, Playwright-MCP, Studio, and Runner.
 * - Parses numeric values, numeric strings, scientific notation (`1e5`), currency strings (`USD 5000`, `$ 5,000`), and cents keys.
 * - Merges blueprint `default` values when omitted from `params`.
 * - Returns the MAXIMUM across all recognized monetary keys (including `quantity * unit_price`), never short-circuiting on `0`.
 * - Returns `NaN` on any unparseable, negative, or non-finite monetary value so `evaluatePolicy` fails closed.
 */
export function extractSafeSpendUsd(
  params?: Record<string, unknown>,
  blueprintDefaults?: Record<string, { default?: unknown; example?: unknown }>,
  explicitAmountUsd?: number,
): number | undefined {
  let maxUsd: number | undefined;
  let sawInvalid = false;

  const consider = (v: number | "invalid" | undefined) => {
    if (v === undefined) return;
    if (v === "invalid") {
      sawInvalid = true;
      return;
    }
    maxUsd = maxUsd === undefined ? v : Math.max(maxUsd, v);
  };

  if (explicitAmountUsd !== undefined) {
    consider(parseMonetaryScalar(explicitAmountUsd));
  }

  const merged: Record<string, unknown> = {};
  if (blueprintDefaults && typeof blueprintDefaults === "object") {
    for (const [k, def] of Object.entries(blueprintDefaults)) {
      if (def && def.default !== undefined) {
        merged[k] = def.default;
      }
    }
  }
  if (params && typeof params === "object") {
    for (const [k, v] of Object.entries(params)) {
      // Treat empty/whitespace strings and null/undefined as unset (matching resolveParams)
      // so `{ amount: "" }` can NEVER overwrite a blueprint default spend with `$0`.
      if (v !== undefined && v !== null && !(typeof v === "string" && v.trim() === "")) {
        merged[k] = v;
      }
    }
  }

  let unitPriceUsd: number | undefined;
  let quantityVal: number | undefined;

  for (const [k, rawVal] of Object.entries(merged)) {
    const norm = normalizeSpendKey(k);
    if (DOLLAR_SPEND_KEYS.has(norm)) {
      const parsed = parseMonetaryScalar(rawVal);
      consider(parsed);
      if (typeof parsed === "number" && UNIT_PRICE_KEYS.has(norm)) {
        unitPriceUsd = unitPriceUsd === undefined ? parsed : Math.max(unitPriceUsd, parsed);
      }
    } else if (CENTS_SPEND_KEYS.has(norm)) {
      const parsed = parseMonetaryScalar(rawVal);
      if (parsed === "invalid") {
        sawInvalid = true;
      } else if (typeof parsed === "number") {
        const dollars = parsed / 100;
        consider(dollars);
        if (UNIT_PRICE_KEYS.has(norm)) {
          unitPriceUsd = unitPriceUsd === undefined ? dollars : Math.max(unitPriceUsd, dollars);
        }
      }
    } else if (QUANTITY_KEYS.has(norm)) {
      const q = parseMonetaryScalar(rawVal);
      if (typeof q === "number" && q > 0) {
        quantityVal = quantityVal === undefined ? q : Math.max(quantityVal, q);
      }
    }
  }

  if (unitPriceUsd !== undefined && quantityVal !== undefined) {
    const product = unitPriceUsd * quantityVal;
    consider(Number.isFinite(product) ? product : "invalid");
  }

  if (sawInvalid) return Number.NaN;
  return maxUsd;
}

function hasPrototypePollutionKey(node: unknown, depth = 0): boolean {
  if (depth > 20 || !node || typeof node !== "object") return false;
  if (Array.isArray(node)) {
    return node.some((el) => hasPrototypePollutionKey(el, depth + 1));
  }
  const rec = node as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (PROTOTYPE_KEYS.has(key)) return true;
    if (hasPrototypePollutionKey(rec[key], depth + 1)) return true;
  }
  return false;
}

const SECRET_REJECTION_MESSAGE =
  "POLICY_SECRET_REJECTED: webrail.policy.json must never store secrets, tokens, cookies, or payment cards. Store credentials in encrypted local vault via `npx webrail vault set`.";

/**
 * Fail-closed zero-secrets & zero-PCI check for `webrail.policy.json`.
 * Rejects any embedded API key, bearer token, password, cookie, auth header, or payment card PAN.
 */
export function assertPolicyHasNoSecrets(raw: unknown): void {
  if (detectPlaintextSecretOrCard(raw) !== null) {
    throw new Error(SECRET_REJECTION_MESSAGE);
  }
  const walk = (node: unknown, depth = 0): void => {
    if (depth > 20 || node === null || node === undefined) return;
    if (typeof node === "string") {
      if (
        isPaymentCardText(node) ||
        isLikelyPaymentCard(node) ||
        POLICY_INLINE_SECRET_RE.test(node) ||
        isSensitiveSecretValue(node)
      ) {
        throw new Error(SECRET_REJECTION_MESSAGE);
      }
      return;
    }
    if (Array.isArray(node)) {
      for (const item of node) {
        walk(item, depth + 1);
      }
      return;
    }
    if (typeof node === "object") {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const lowerKey = k.toLowerCase().trim();
        if (
          FORBIDDEN_HEADERS.has(lowerKey) ||
          POLICY_FORBIDDEN_KEY_RE.test(lowerKey) ||
          isSensitiveParamKey(k) ||
          isPaymentPciParamKey(k) ||
          isPaymentCardText(k) ||
          isLikelyPaymentCard(k) ||
          POLICY_INLINE_SECRET_RE.test(k)
        ) {
          throw new Error(SECRET_REJECTION_MESSAGE);
        }
        walk(v, depth + 1);
      }
    }
  };
  walk(raw, 0);
}

function validatePolicyPatterns(policy: WebRailPolicy): void {
  const lists: Array<[string, string[] | undefined]> = [
    ["allowDomains", policy.allowDomains],
    ["denyDomains", policy.denyDomains],
    ["allowReadDomains", policy.allowReadDomains],
    ["denyReadDomains", policy.denyReadDomains],
    ["allowWriteDomains", policy.allowWriteDomains],
    ["denyWriteDomains", policy.denyWriteDomains],
    ["domains", Object.keys(policy.domains)],
  ];
  for (const [field, patterns] of lists) {
    if (!patterns) continue;
    for (const pat of patterns) {
      if (!isValidDomainPattern(pat)) {
        throw new Error(
          `POLICY_INVALID: Invalid domain pattern "${pat}" in ${field}. Use exact domains (example.com), wildcards (*.example.com), or *.`,
        );
      }
    }
  }
}

export function parsePolicyObject(raw: unknown): WebRailPolicy {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("POLICY_INVALID: Policy must be a JSON object.");
  }
  assertPolicyHasNoSecrets(raw);
  if (hasPrototypePollutionKey(raw)) {
    throw new Error("POLICY_INVALID: Unsafe object key rejected in policy file.");
  }
  let parsed: WebRailPolicy;
  try {
    parsed = WebRailPolicySchema.parse(raw);
  } catch (err) {
    if (err instanceof z.ZodError) {
      const detail = err.issues
        .map((i) => `${i.path.join(".") || "root"}: ${i.message}`)
        .join("; ");
      throw new Error(`POLICY_INVALID: Invalid webrail.policy.json schema (${detail}).`);
    }
    throw new Error(
      `POLICY_INVALID: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  validatePolicyPatterns(parsed);
  return parsed;
}

/**
 * Resolves the active policy file path without walking parent directories above `cwd`.
 */
export function resolvePolicyPath(
  cwd = process.cwd(),
  explicitPath?: string,
): { policyPath: string | null; source: "env" | "project" | "default"; exists: boolean } {
  if (explicitPath?.trim()) {
    const resolved = path.resolve(explicitPath.trim());
    const exists = fs.existsSync(resolved);
    return {
      policyPath: resolved,
      source: exists ? "env" : "default",
      exists,
    };
  }
  const envPath = process.env.WEBRAIL_POLICY_PATH?.trim();
  if (envPath) {
    const resolved = path.resolve(envPath);
    const exists = fs.existsSync(resolved);
    return {
      policyPath: resolved,
      source: exists ? "env" : "default",
      exists,
    };
  }
  const rootPolicy = path.resolve(cwd, "webrail.policy.json");
  if (fs.existsSync(rootPolicy)) {
    return { policyPath: rootPolicy, source: "project", exists: true };
  }
  const nestedPolicy = path.resolve(cwd, ".webrail", "policy.json");
  if (fs.existsSync(nestedPolicy)) {
    return { policyPath: nestedPolicy, source: "project", exists: true };
  }
  return { policyPath: null, source: "default", exists: false };
}

/**
 * Loads `webrail.policy.json` fail-closed. When no policy file exists, returns `DEFAULT_POLICY`
 * with `source: "default"` (unless `mustExist: true`). When a file exists and is malformed,
 * violates strict schema, disables `zeroPci`, or embeds secrets/PANs, throws immediately.
 */
export function loadPolicy(opts?: {
  cwd?: string;
  policyPath?: string;
  mustExist?: boolean;
}): LoadedPolicy {
  const cwd = opts?.cwd ?? process.cwd();
  const resolved = resolvePolicyPath(cwd, opts?.policyPath);
  if (!resolved.exists || !resolved.policyPath) {
    if (opts?.mustExist) {
      throw new Error(
        `POLICY_NOT_FOUND: Policy file not found at ${resolved.policyPath ?? path.resolve(cwd, "webrail.policy.json")}.`,
      );
    }
    return {
      policy: DEFAULT_POLICY,
      source: "default",
      policyPath: resolved.policyPath,
      exists: false,
    };
  }

  let rawText: string;
  try {
    if (resolved.source === "project") {
      assertPathWithinRoot(resolved.policyPath, cwd);
    } else {
      assertNotSymlink(resolved.policyPath);
    }
    rawText = fs.readFileSync(resolved.policyPath, "utf-8");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.startsWith("SYMLINK_ESCAPE_BLOCKED:")) {
      throw err;
    }
    throw new Error(
      `POLICY_INVALID: Unable to read policy file ${resolved.policyPath}: ${msg}`,
    );
  }

  let rawObj: unknown;
  try {
    rawObj = JSON.parse(rawText);
  } catch (err) {
    throw new Error(
      `POLICY_INVALID: Malformed JSON in ${resolved.policyPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const policy = parsePolicyObject(rawObj);
  return {
    policy,
    source: resolved.source === "default" ? "project" : resolved.source,
    policyPath: resolved.policyPath,
    exists: true,
  };
}

export function loadProjectPolicy(cwd?: string, explicitPath?: string): LoadedPolicy {
  return loadPolicy({ cwd, policyPath: explicitPath });
}

export function savePolicyFile(
  policy: unknown,
  filePath: string,
  opts?: { rootDir?: string },
): WebRailPolicy {
  const validated = parsePolicyObject(policy);
  const resolved = path.resolve(filePath);
  if (opts?.rootDir) {
    assertPathWithinRoot(resolved, opts.rootDir);
  } else {
    assertNotSymlink(resolved);
  }
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmp = `${resolved}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(validated, null, 2) + "\n", {
    encoding: "utf-8",
    mode: 0o644,
  });
  fs.renameSync(tmp, resolved);
  return validated;
}

export function saveProjectPolicy(
  policy: unknown,
  cwd = process.cwd(),
  outPath?: string,
): { policy: WebRailPolicy; policyPath: string } {
  const resolvedCwd = path.resolve(cwd);
  const target = outPath?.trim()
    ? path.resolve(resolvedCwd, outPath.trim())
    : path.resolve(resolvedCwd, "webrail.policy.json");
  const isInsideCwd = !path.relative(resolvedCwd, target).startsWith("..");
  const saved = savePolicyFile(policy, target, isInsideCwd ? { rootDir: resolvedCwd } : undefined);
  return { policy: saved, policyPath: target };
}

export function initProjectPolicy(
  cwd = process.cwd(),
  opts?: { outPath?: string; mode?: "enforce" | "audit"; force?: boolean },
): { created: boolean; policy: WebRailPolicy; policyPath: string } {
  const resolvedCwd = path.resolve(cwd);
  const target = opts?.outPath?.trim()
    ? path.resolve(resolvedCwd, opts.outPath.trim())
    : path.resolve(resolvedCwd, "webrail.policy.json");
  const isInsideCwd = !path.relative(resolvedCwd, target).startsWith("..");
  if (isInsideCwd) {
    assertPathWithinRoot(target, resolvedCwd);
  } else {
    assertNotSymlink(target);
  }

  return withExclusiveFileLock(target, () => {
    if (isInsideCwd) {
      assertPathWithinRoot(target, resolvedCwd);
    } else {
      assertNotSymlink(target);
    }
    const starter = createStarterPolicy({ mode: opts?.mode });
    if (!opts?.force) {
      fs.mkdirSync(path.dirname(target), { recursive: true });
      const content = JSON.stringify(starter, null, 2) + "\n";
      try {
        // Atomic O_CREAT | O_EXCL creation prevents concurrent init races
        fs.writeFileSync(target, content, {
          encoding: "utf-8",
          mode: 0o644,
          flag: "wx",
        });
        return { created: true, policy: starter, policyPath: target };
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === "EEXIST") {
          const existing = loadPolicy({ cwd: resolvedCwd, policyPath: target, mustExist: true });
          return { created: false, policy: existing.policy, policyPath: target };
        }
        throw err;
      }
    }
    const saved = savePolicyFile(starter, target, isInsideCwd ? { rootDir: resolvedCwd } : undefined);
    return { created: true, policy: saved, policyPath: target };
  });
}

function findMostSpecificDomainRule(
  domain: string,
  rules: Record<string, DomainPolicyRule>,
): { pattern: string; rule: DomainPolicyRule } | null {
  let best: { pattern: string; rule: DomainPolicyRule; score: number } | null = null;
  for (const [pattern, rule] of Object.entries(rules)) {
    if (!matchPolicyDomain(domain, pattern)) continue;
    const raw = pattern.trim().toLowerCase();
    let score = 0;
    if (raw === "*") {
      score = 0;
    } else if (raw.startsWith("*.")) {
      score = normalizePolicyHost(raw.slice(2), false).length;
    } else {
      score = 1_000_000 + normalizePolicyHost(raw, false).length;
    }
    if (!best || score > best.score) {
      best = { pattern, rule, score };
    }
  }
  return best ? { pattern: best.pattern, rule: best.rule } : null;
}

function buildWritePolicyBridge(limits: {
  maxWritesPerDay?: number;
  maxAmountUsdPerDay?: number;
}): WritePolicyConfig | undefined {
  if (limits.maxWritesPerDay === undefined && limits.maxAmountUsdPerDay === undefined) {
    return undefined;
  }
  return {
    ...(limits.maxWritesPerDay !== undefined ? { maxWritesPerDay: limits.maxWritesPerDay } : {}),
    ...(limits.maxAmountUsdPerDay !== undefined
      ? { maxAmountUsdPerDay: limits.maxAmountUsdPerDay }
      : {}),
  };
}

/**
 * Merges a policy's `writePolicyBridge` with a caller-supplied `WritePolicyConfig`,
 * always keeping the stricter numeric bound when both specify a limit.
 */
export function mergeWritePolicy(
  callerPolicy?: WritePolicyConfig,
  bridge?: WritePolicyConfig,
): WritePolicyConfig | undefined {
  if (!callerPolicy && !bridge) return undefined;
  if (!bridge) return callerPolicy;
  if (!callerPolicy) return { ...bridge };
  const pickMin = (a?: number, b?: number): number | undefined => {
    if (a === undefined) return b;
    if (b === undefined) return a;
    return Math.min(a, b);
  };
  return {
    ...callerPolicy,
    maxWritesPerDay: pickMin(callerPolicy.maxWritesPerDay, bridge.maxWritesPerDay),
    maxAmountUsdPerDay: pickMin(callerPolicy.maxAmountUsdPerDay, bridge.maxAmountUsdPerDay),
  };
}

function isLoadedPolicy(v: LoadedPolicy | WebRailPolicy): v is LoadedPolicy {
  return "policy" in v && "source" in v;
}

/**
 * Deterministic, fail-closed policy evaluator for reads and writes.
 * Accepts either a `LoadedPolicy` (recommended) or a raw `WebRailPolicy`.
 */
export function evaluatePolicy(
  loadedOrPolicy: LoadedPolicy | WebRailPolicy,
  input: PolicyEvaluationInput,
): PolicyEvaluationResult {
  const policy: WebRailPolicy = isLoadedPolicy(loadedOrPolicy)
    ? loadedOrPolicy.policy
    : loadedOrPolicy;
  const policySource: LoadedPolicy["source"] = isLoadedPolicy(loadedOrPolicy)
    ? loadedOrPolicy.source
    : "project";

  const exactDomain = normalizePolicyHost(input.domain, false);
  const cleanDomain = normalizePolicyHost(input.domain, true);
  if (!exactDomain || !cleanDomain) {
    return {
      allowed: false,
      decision: "deny",
      enforced: true,
      policySource,
      policyMode: policy.mode,
      matchedRule: "domain_validation",
      code: "POLICY_DOMAIN_INVALID",
      reason: `Invalid or empty target domain "${String(input.domain ?? "").slice(0, 80)}". Policy fails closed.`,
      effectiveLimits: {
        allowRead: false,
        allowWrite: false,
        requireIdempotencyKey: true,
      },
    };
  }
  const specific = findMostSpecificDomainRule(exactDomain, policy.domains);
  const effectiveLimits = {
    allowRead: specific?.rule.allowRead ?? policy.defaults.allowRead,
    allowWrite: specific?.rule.allowWrite ?? policy.defaults.allowWrite,
    requireIdempotencyKey:
      specific?.rule.requireIdempotencyKey ?? policy.defaults.requireIdempotencyKeyForWrites,
    maxWriteUsd: specific?.rule.maxWriteUsd ?? policy.defaults.maxWriteUsd,
    requireWatchInBrowserAboveUsd:
      specific?.rule.requireWatchInBrowserAboveUsd ??
      policy.defaults.requireWatchInBrowserAboveUsd,
    maxWritesPerDay: specific?.rule.maxWritesPerDay ?? policy.defaults.maxWritesPerDay,
    maxAmountUsdPerDay: specific?.rule.maxAmountUsdPerDay ?? policy.defaults.maxAmountUsdPerDay,
  };
  const writePolicyBridge =
    policy.mode === "enforce" ? buildWritePolicyBridge(effectiveLimits) : undefined;

  const evalContextFields = {
    ...(input.watchInBrowser !== undefined ? { watchInBrowser: input.watchInBrowser } : {}),
    ...(input.humanApproved !== undefined ? { humanApproved: input.humanApproved } : {}),
    ...(input.autoSubmit !== undefined ? { autoSubmit: input.autoSubmit } : {}),
  };

  const finalizeViolation = (
    decision: "deny" | "require_watch",
    code: string,
    reason: string,
    matchedRule?: string,
  ): PolicyEvaluationResult => {
    if (policy.mode === "audit") {
      return {
        allowed: true,
        decision: "allow",
        wouldDecision: decision,
        enforced: false,
        policySource,
        policyMode: "audit",
        matchedRule,
        code,
        reason,
        requiresWatchInBrowser: false,
        ...evalContextFields,
        effectiveLimits,
      };
    }
    return {
      allowed: false,
      decision,
      enforced: true,
      policySource,
      policyMode: "enforce",
      matchedRule,
      code,
      reason,
      ...(decision === "require_watch" ? { requiresWatchInBrowser: true } : {}),
      ...evalContextFields,
      ...(writePolicyBridge ? { writePolicyBridge } : {}),
      effectiveLimits,
    };
  };

  // 1. Global denyDomains
  const deniedPattern = policy.denyDomains.find((p) => matchPolicyDomain(exactDomain, p));
  if (deniedPattern) {
    return finalizeViolation(
      "deny",
      "POLICY_DOMAIN_DENIED",
      `Domain "${cleanDomain || input.domain}" is blocked by denyDomains rule "${deniedPattern}" in webrail.policy.json.`,
      `denyDomains:${deniedPattern}`,
    );
  }

  // 2. Action-specific deny lists (optional extensions)
  if (input.actionKind === "read" && policy.denyReadDomains?.length) {
    const matched = policy.denyReadDomains.find((p) => matchPolicyDomain(exactDomain, p));
    if (matched) {
      return finalizeViolation(
        "deny",
        "POLICY_READ_DENIED",
        `Read actions on "${cleanDomain || input.domain}" are blocked by denyReadDomains rule "${matched}".`,
        `denyReadDomains:${matched}`,
      );
    }
  }
  if (input.actionKind === "write" && policy.denyWriteDomains?.length) {
    const matched = policy.denyWriteDomains.find((p) => matchPolicyDomain(exactDomain, p));
    if (matched) {
      return finalizeViolation(
        "deny",
        "POLICY_WRITE_DENIED",
        `Write actions on "${cleanDomain || input.domain}" are blocked by denyWriteDomains rule "${matched}".`,
        `denyWriteDomains:${matched}`,
      );
    }
  }

  // 3. Global allowDomains allowlist
  if (policy.allowDomains.length > 0) {
    const allowedMatch = policy.allowDomains.find((p) => matchPolicyDomain(exactDomain, p));
    if (!allowedMatch) {
      return finalizeViolation(
        "deny",
        "POLICY_DOMAIN_NOT_ALLOWED",
        `Domain "${cleanDomain || input.domain}" is not in allowDomains of webrail.policy.json.`,
        "allowDomains",
      );
    }
  }

  // 4. Action-specific allow lists (optional extensions)
  if (input.actionKind === "read" && policy.allowReadDomains && policy.allowReadDomains.length > 0) {
    const allowedMatch = policy.allowReadDomains.find((p) => matchPolicyDomain(exactDomain, p));
    if (!allowedMatch) {
      return finalizeViolation(
        "deny",
        "POLICY_READ_DENIED",
        `Read actions on "${cleanDomain || input.domain}" are not listed in allowReadDomains.`,
        "allowReadDomains",
      );
    }
  }
  if (
    input.actionKind === "write" &&
    policy.allowWriteDomains &&
    policy.allowWriteDomains.length > 0
  ) {
    const allowedMatch = policy.allowWriteDomains.find((p) => matchPolicyDomain(exactDomain, p));
    if (!allowedMatch) {
      return finalizeViolation(
        "deny",
        "POLICY_WRITE_DENIED",
        `Write actions on "${cleanDomain || input.domain}" are not listed in allowWriteDomains.`,
        "allowWriteDomains",
      );
    }
  }

  const ruleLabel = specific ? `domains:${specific.pattern}` : "defaults";

  // 5. Read / Write rule checks
  if (input.actionKind === "read") {
    if (!effectiveLimits.allowRead) {
      return finalizeViolation(
        "deny",
        "POLICY_READ_DENIED",
        `Read actions on "${cleanDomain || input.domain}" are disabled by ${ruleLabel} in webrail.policy.json.`,
        ruleLabel,
      );
    }
  } else {
    if (!effectiveLimits.allowWrite) {
      return finalizeViolation(
        "deny",
        "POLICY_WRITE_DENIED",
        `Write actions on "${cleanDomain || input.domain}" are disabled by ${ruleLabel} in webrail.policy.json.`,
        ruleLabel,
      );
    }
    if (
      effectiveLimits.requireIdempotencyKey &&
      !input.dryRun &&
      !input.idempotencyKey?.trim()
    ) {
      return finalizeViolation(
        "deny",
        "POLICY_IDEMPOTENCY_REQUIRED",
        `Write action on "${cleanDomain || input.domain}" requires an idempotencyKey under ${ruleLabel} in webrail.policy.json.`,
        ruleLabel,
      );
    }
    if (
      input.amountUsd !== undefined &&
      (typeof input.amountUsd !== "number" || !Number.isFinite(input.amountUsd) || input.amountUsd < 0)
    ) {
      return {
        allowed: false,
        decision: "deny",
        enforced: true,
        policySource,
        policyMode: policy.mode,
        matchedRule: ruleLabel,
        code: "POLICY_INVALID_AMOUNT",
        reason: `Invalid spend amount on "${cleanDomain}": amountUsd must be a finite non-negative number.`,
        effectiveLimits,
      };
    }
    const spend = input.amountUsd ?? 0;
    if (effectiveLimits.maxWriteUsd !== undefined && spend > effectiveLimits.maxWriteUsd) {
      return finalizeViolation(
        "deny",
        "POLICY_MAX_WRITE_USD_EXCEEDED",
        `Write amount $${spend.toFixed(2)} on "${cleanDomain}" exceeds policy maxWriteUsd limit of $${effectiveLimits.maxWriteUsd.toFixed(2)}.`,
        ruleLabel,
      );
    }
    // Autonomous headless autoSubmit MUST NEVER bypass requireWatchInBrowserAboveUsd.
    // Only explicit humanApproved === true OR interactive watchInBrowser pause (watchInBrowser: true && !autoSubmit) satisfies it.
    const interactiveWatchPause =
      input.watchInBrowser === true && input.autoSubmit !== true;
    if (
      effectiveLimits.requireWatchInBrowserAboveUsd !== undefined &&
      spend > effectiveLimits.requireWatchInBrowserAboveUsd &&
      !input.dryRun &&
      input.humanApproved !== true &&
      !interactiveWatchPause
    ) {
      return finalizeViolation(
        "require_watch",
        "POLICY_WATCH_REQUIRED",
        `Write amount $${spend.toFixed(2)} on "${cleanDomain}" exceeds watch-in-browser threshold $${effectiveLimits.requireWatchInBrowserAboveUsd.toFixed(2)}. Review in browser or pass explicit approval.`,
        ruleLabel,
      );
    }
  }

  return {
    allowed: true,
    decision: "allow",
    enforced: policy.mode === "enforce",
    policySource,
    policyMode: policy.mode,
    matchedRule: specific ? `domains:${specific.pattern}` : undefined,
    ...evalContextFields,
    ...(writePolicyBridge ? { writePolicyBridge } : {}),
    effectiveLimits,
  };
}

export interface PolicyUrlCheckContext {
  amountUsd?: number;
  idempotencyKey?: string;
  dryRun?: boolean;
  humanApproved?: boolean;
  watchInBrowser?: boolean;
  autoSubmit?: boolean;
}

const POLICY_CHECKER_LOADED_KEY = Symbol.for("webrail.policyChecker.loadedPolicy");
const POLICY_CHECKER_CTX_KEY = Symbol.for("webrail.policyChecker.context");

/**
 * Extracts the underlying `LoadedPolicy` attached to a checker created via `createPolicyUrlChecker`,
 * enabling browser guards and runner post-resolve checks to access the loaded policy object.
 */
export function getLoadedPolicyFromChecker(checker: unknown): LoadedPolicy | null {
  if (typeof checker !== "function") return null;
  const meta = (checker as unknown as Record<symbol, unknown>)[POLICY_CHECKER_LOADED_KEY];
  if (meta && typeof meta === "object" && "policy" in meta) {
    return meta as LoadedPolicy;
  }
  return null;
}

/**
 * Extracts the `PolicyUrlCheckContext` attached to a checker created via `createPolicyUrlChecker`.
 */
export function getPolicyContextFromChecker(checker: unknown): PolicyUrlCheckContext | undefined {
  if (typeof checker !== "function") return undefined;
  const meta = (checker as unknown as Record<symbol, unknown>)[POLICY_CHECKER_CTX_KEY];
  if (meta && typeof meta === "object") {
    return meta as PolicyUrlCheckContext;
  }
  return undefined;
}

/**
 * Composes two URL policy checkers sequentially while preserving `LoadedPolicy` metadata for browser subresource checks.
 */
export function composePolicyUrlCheckers(
  primary: (url: string, actionKind: "read" | "write") => void,
  secondary: (url: string, actionKind: "read" | "write") => void,
  loaded?: LoadedPolicy | null,
): (url: string, actionKind: "read" | "write") => void {
  const combined = (url: string, actionKind: "read" | "write") => {
    primary(url, actionKind);
    secondary(url, actionKind);
  };
  const resolvedLoaded =
    loaded ?? getLoadedPolicyFromChecker(secondary) ?? getLoadedPolicyFromChecker(primary);
  if (resolvedLoaded) {
    Object.defineProperty(combined, POLICY_CHECKER_LOADED_KEY, {
      value: resolvedLoaded,
      enumerable: false,
      configurable: false,
    });
  }
  return combined;
}

/**
 * Builds a synchronous URL-level policy checker callback suitable for HTTP redirect hops,
 * runner preFlight/primary/postActionVerify URLs, and browser navigation guards.
 */
export function createPolicyUrlChecker(
  loadedOrPolicy: LoadedPolicy | WebRailPolicy,
  ctx?: PolicyUrlCheckContext,
): (url: string, actionKind: "read" | "write") => void {
  const normalizedLoaded: LoadedPolicy =
    "policy" in loadedOrPolicy && "source" in loadedOrPolicy
      ? loadedOrPolicy
      : {
          policy: loadedOrPolicy,
          source: "project",
          policyPath: null,
          exists: true,
        };
  const checker = (url: string, actionKind: "read" | "write") => {
    const res = evaluatePolicy(loadedOrPolicy, {
      domain: url,
      actionKind,
      ...(actionKind === "write" && ctx
        ? {
            amountUsd: ctx.amountUsd,
            idempotencyKey: ctx.idempotencyKey,
            dryRun: ctx.dryRun,
            humanApproved: ctx.humanApproved,
            watchInBrowser: ctx.watchInBrowser,
            autoSubmit: ctx.autoSubmit,
          }
        : {}),
    });
    if (!res.allowed) {
      throw new Error(
        `${res.code ?? "POLICY_DENIED"}: ${res.reason ?? `Target "${url}" blocked by webrail.policy.json.`}`,
      );
    }
  };
  Object.defineProperty(checker, POLICY_CHECKER_LOADED_KEY, {
    value: normalizedLoaded,
    enumerable: false,
    configurable: false,
  });
  if (ctx) {
    Object.defineProperty(checker, POLICY_CHECKER_CTX_KEY, {
      value: { ...ctx },
      enumerable: false,
      configurable: false,
    });
  }
  return checker;
}
