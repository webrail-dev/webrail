import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WebRailClient } from "../adapter/playwright-dropin.js";
import type { ParamsMap } from "../engine/extractor.js";
import type { RunOptions, RunResult } from "../engine/runner.js";
import { assertZeroPciParams } from "../engine/safety-policy.js";
import type { Blueprint, InputParam, Tier2Dom } from "../schema/blueprint.js";
import { LocalBlindVault } from "../vault/local-vault.js";

const __sidecarDir = path.dirname(fileURLToPath(import.meta.url));
const MAX_BODY_BYTES = 1024 * 1024; // Strict 1 MiB payload cap
const BODY_READ_TIMEOUT_MS = 15_000;
const DEFAULT_DISCOVER_LIMIT = 50;
const MAX_DISCOVER_LIMIT = 200;
const DEFAULT_MAX_CONCURRENT_RUNS = 16;
const ALLOWED_LOOPBACK_BIND_HOSTS = new Set(["127.0.0.1", "::1"]);
const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function readPackageVersion(): string {
  try {
    const pkgPath = path.resolve(__sidecarDir, "../../package.json");
    const raw = JSON.parse(fs.readFileSync(pkgPath, "utf-8")) as { version?: unknown };
    if (typeof raw.version === "string" && raw.version.trim()) {
      return raw.version.trim();
    }
  } catch {
    // fall back cleanly
  }
  return "1.2.0";
}

const PACKAGE_VERSION = readPackageVersion();

export interface LocalSidecarOptions {
  /** Loopback bind address: strictly `127.0.0.1` (default) or `::1`. Non-loopback hosts throw. */
  host?: string;
  /** Port to listen on (default `8787`; pass `0` for an ephemeral port). */
  port?: number;
  /** Optional local blueprint registry directory. */
  registryDir?: string;
  /** Optional remote registry URL override (pass `""` to disable remote sync). */
  registryUrl?: string;
  /** Optional remote registry API key. */
  apiKey?: string;
  /** Optional encrypted local vault instance (or pass `vaultPath`). */
  vault?: LocalBlindVault;
  /** Optional encrypted local vault file path (used if `vault` is not provided). */
  vaultPath?: string;
  /** Optional vault passphrase (used with `vaultPath`). */
  vaultPassphrase?: string;
  /**
   * Optional static Bearer token (falls back to `WEBRAIL_SIDECAR_TOKEN` env var when undefined).
   * Explicitly blank tokens throw `SIDECAR_TOKEN_INVALID` rather than silently disabling auth.
   */
  token?: string;
  /** Optional org/tenant ID to strictly pin discover & run requests to one org. */
  orgId?: string;
  /**
   * Allow clients on an unpinned sidecar to supply `orgId` / `tenantScope` per request.
   * Defaults to `false` (fail-closed) so a shared sidecar token cannot enumerate arbitrary local orgs.
   */
  allowClientTenantScope?: boolean;
  /**
   * Allow clients to pass `cdpUrl`, `reuseExistingPage`, or `allowAuthenticatedDomMutation` in `/v1/run`.
   * Defaults to `false` (fail-closed).
   */
  allowCdp?: boolean;
  /**
   * Allow clients to opt into debug `diagnostics` arrays in `/v1/run` responses.
   * Defaults to `false` so internal operational details are never exposed to ordinary API callers.
   */
  allowDebugDiagnostics?: boolean;
  /** Maximum concurrent `/v1/run` executions before returning HTTP 503 (default 16). */
  maxConcurrentRuns?: number;
  /** When true, enforces offline mode across all `/v1/run` requests. */
  offline?: boolean;
  /** Optional default `autoLearnOnMiss` setting for the underlying WebRailClient (defaults to `false`). */
  autoLearnOnMiss?: boolean;
  /** Optional default `allowBrowserFallback` when caller omits it in `/v1/run`. */
  defaultAllowBrowserFallback?: boolean;
}

export interface SidecarDiscoverEntry {
  id: string;
  domain: string;
  intent: string;
  actionKind: "read" | "write";
  visibility: "public" | "private";
  orgId?: string;
  version: number;
  description: string;
  inputs: Record<string, InputParam>;
  tier2_dom?: Tier2Dom;
  hasTier1Http: boolean;
  hasTier2Dom: boolean;
  preferredMode: "direct" | "browser";
  avgDirectMs: number;
}

export interface LocalSidecarHandle {
  server: http.Server;
  client: WebRailClient;
  host: "127.0.0.1" | "::1";
  port: number;
  url: string;
  authMode: "bearer" | "none";
  close: () => Promise<void>;
}

/**
 * Strictly validates that the sidecar bind host is literal loopback (`127.0.0.1` or `::1`).
 * Refuses `0.0.0.0`, `::`, private LAN IPs, public IPs, and hostnames to prevent VPC/LAN exposure.
 */
export function assertLoopbackSidecarHost(rawHost?: string): "127.0.0.1" | "::1" {
  const hostInput = rawHost === undefined ? "127.0.0.1" : rawHost;
  const normalized = hostInput.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!ALLOWED_LOOPBACK_BIND_HOSTS.has(normalized)) {
    throw new Error(
      `SIDECAR_HOST_UNSAFE: Local sidecar must bind strictly to loopback (127.0.0.1 or ::1); refused host "${hostInput}".`,
    );
  }
  return normalized as "127.0.0.1" | "::1";
}

function sha256Digest(value: string): Buffer {
  return crypto.createHash("sha256").update(value, "utf-8").digest();
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  if (!val || typeof val !== "object" || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function hasForbiddenObjectKey(obj: unknown, depth = 0): boolean {
  if (depth > 20 || !obj || typeof obj !== "object") return false;
  if (Array.isArray(obj)) {
    return obj.some((item) => hasForbiddenObjectKey(item, depth + 1));
  }
  for (const key of Object.keys(obj as Record<string, unknown>)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key)) return true;
    if (hasForbiddenObjectKey((obj as Record<string, unknown>)[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  if (res.writableEnded || res.headersSent) return;
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(Buffer.byteLength(payload, "utf-8")),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "content-security-policy": "frame-ancestors 'none'",
    ...extraHeaders,
  });
  res.end(payload);
}

class BodyReadError extends Error {
  readonly status: number;
  readonly errorCode: string;
  constructor(status: number, errorCode: string, message: string) {
    super(message);
    this.status = status;
    this.errorCode = errorCode;
  }
}

function readJsonBodyStrict(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const rawCt = req.headers["content-type"];
    const mediaType =
      typeof rawCt === "string" ? rawCt.split(";")[0]!.trim().toLowerCase() : "";
    if (mediaType !== "application/json") {
      reject(
        new BodyReadError(
          415,
          "UNSUPPORTED_MEDIA_TYPE",
          "Content-Type must be application/json.",
        ),
      );
      return;
    }

    const contentLengthHeader = req.headers["content-length"];
    if (typeof contentLengthHeader === "string" && contentLengthHeader.trim().length > 0) {
      const declared = Number(contentLengthHeader.trim());
      if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
        reject(
          new BodyReadError(
            413,
            "PAYLOAD_TOO_LARGE",
            `Request body exceeds ${MAX_BODY_BYTES} byte (1 MB) limit.`,
          ),
        );
        return;
      }
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
    };

    const fail = (err: BodyReadError) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const timer = setTimeout(() => {
      fail(new BodyReadError(408, "REQUEST_TIMEOUT", "Request body read timed out."));
    }, BODY_READ_TIMEOUT_MS);

    const onData = (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf-8");
      totalBytes += buf.byteLength;
      if (totalBytes > MAX_BODY_BYTES) {
        chunks.length = 0;
        fail(
          new BodyReadError(
            413,
            "PAYLOAD_TOO_LARGE",
            `Request body exceeds ${MAX_BODY_BYTES} byte (1 MB) limit.`,
          ),
        );
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      const raw = Buffer.concat(chunks).toString("utf-8").trim();
      chunks.length = 0;
      if (!raw) {
        reject(
          new BodyReadError(400, "INVALID_JSON", "Request body must be a JSON object."),
        );
        return;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        reject(
          new BodyReadError(400, "INVALID_JSON", "Request body contains malformed JSON."),
        );
        return;
      }
      if (!isPlainObject(parsed)) {
        reject(
          new BodyReadError(400, "INVALID_JSON", "Request body must be a JSON object."),
        );
        return;
      }
      if (hasForbiddenObjectKey(parsed)) {
        reject(
          new BodyReadError(400, "INVALID_PARAMS", "Request body contains forbidden object keys."),
        );
        return;
      }
      resolve(parsed);
    };

    const onError = () => {
      fail(new BodyReadError(400, "BODY_READ_ERROR", "Failed to read request body."));
    };

    const onAborted = () => {
      fail(new BodyReadError(400, "REQUEST_ABORTED", "Client aborted request."));
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
  });
}

function mapRunResultStatusCode(result: RunResult): number {
  if (result.ok) return 200;
  const code = result.errorCode ?? "";
  if (
    code === "ZERO_PCI_BLOCKED" ||
    code === "INVALID_PARAMS" ||
    code === "INVALID_PARAM" ||
    code === "MISSING_REQUIRED_PARAM" ||
    code === "SHOW_BROWSER_REQUIRES_PAGE" ||
    code === "CDP_URL_UNSAFE"
  ) {
    return 400;
  }
  if (code === "AUTH_REQUIRED" || code === "VAULT_SECRET_MISSING") {
    return 401;
  }
  if (
    code.startsWith("POLICY_") ||
    code === "SSRF_BLOCKED" ||
    code === "CDP_MUTATION_BLOCKED" ||
    code === "VAULT_HOST_BLOCKED" ||
    code === "OFFLINE_BLOCKED"
  ) {
    return 403;
  }
  if (code === "BLUEPRINT_NOT_FOUND") {
    return 404;
  }
  if (code === "IDEMPOTENCY_CONFLICT") {
    return 409;
  }
  return 502;
}

function serializeDiscoverBlueprint(bp: Blueprint): SidecarDiscoverEntry {
  return {
    id: bp.id,
    domain: bp.domain,
    intent: bp.intent,
    actionKind: bp.actionKind,
    visibility: bp.visibility,
    ...(bp.orgId ? { orgId: bp.orgId } : {}),
    version: bp.version,
    description: bp.description,
    inputs: bp.inputs,
    ...(bp.tier2_dom ? { tier2_dom: bp.tier2_dom } : {}),
    hasTier1Http: Boolean(bp.tier1_http),
    hasTier2Dom: Boolean(bp.tier2_dom),
    preferredMode: bp.telemetry.preferredMode,
    avgDirectMs: bp.telemetry.avgTier1Ms,
  };
}

function sanitizeOperationalText(raw?: string): string | undefined {
  if (!raw) return undefined;
  const firstLine = raw.split("\n")[0] ?? "";
  return firstLine
    .replace(/Call log:[\s\S]*$/i, "")
    .replace(/(?:\/(?:Users|home|tmp|var|private|etc|opt|srv|root)\/[^\s"'`)]+|[A-Za-z]:\\[^\s"'`)]+)/g, "[REDACTED_PATH]")
    .replace(/npx\s+webrail\s+vault\s+set\s+[^\n]+/gi, "Configure the required vault binding on the sidecar host.")
    .trim()
    .slice(0, 300);
}

function sanitizeRunResultForSidecar(
  result: RunResult,
  includeDiagnostics: boolean,
): RunResult {
  const { diagnostics, error, recoveryHint, ...rest } = result;
  const cleanError = sanitizeOperationalText(error);
  const cleanHint = sanitizeOperationalText(recoveryHint);
  return {
    ...rest,
    ...(cleanError ? { error: cleanError } : {}),
    ...(cleanHint ? { recoveryHint: cleanHint } : {}),
    ...(includeDiagnostics && diagnostics ? { diagnostics } : {}),
  };
}

function extractSafeRunOptions(
  rawOptions: unknown,
  serverOpts: {
    pinnedOrgId?: string;
    allowClientTenantScope: boolean;
    allowCdp: boolean;
    allowDebugDiagnostics: boolean;
    pinnedOffline?: boolean;
    defaultAllowBrowserFallback?: boolean;
  },
): { ok: true; options: RunOptions } | { ok: false; status: number; errorCode: string; error: string } {
  if (rawOptions === undefined) {
    return {
      ok: true,
      options: {
        ...(serverOpts.pinnedOrgId ? { tenantScope: serverOpts.pinnedOrgId } : {}),
        ...(serverOpts.pinnedOffline ? { offline: true } : {}),
        ...(serverOpts.defaultAllowBrowserFallback !== undefined
          ? { allowBrowserFallback: serverOpts.defaultAllowBrowserFallback }
          : {}),
      },
    };
  }
  if (!isPlainObject(rawOptions)) {
    return {
      ok: false,
      status: 400,
      errorCode: "INVALID_PARAMS",
      error: "options must be a JSON object.",
    };
  }
  if (rawOptions.showBrowser === true) {
    return {
      ok: false,
      status: 400,
      errorCode: "SHOW_BROWSER_REQUIRES_PAGE",
      error:
        "showBrowser: true cannot run over the stateless HTTP sidecar. Use GET /v1/discover to fetch tier2_dom.steps and execute them in your local Playwright page.",
    };
  }

  const out: RunOptions = {};

  if (rawOptions.limit !== undefined) {
    if (typeof rawOptions.limit !== "number" || !Number.isInteger(rawOptions.limit) || rawOptions.limit < 1 || rawOptions.limit > 250) {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.limit must be an integer between 1 and 250." };
    }
    out.limit = rawOptions.limit;
  }
  if (rawOptions.timeoutMs !== undefined) {
    if (typeof rawOptions.timeoutMs !== "number" || !Number.isFinite(rawOptions.timeoutMs) || rawOptions.timeoutMs < 500 || rawOptions.timeoutMs > 60_000) {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.timeoutMs must be between 500 and 60000." };
    }
    out.timeoutMs = Math.round(rawOptions.timeoutMs);
  }
  if (rawOptions.noCache !== undefined) {
    if (typeof rawOptions.noCache !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.noCache must be a boolean." };
    }
    out.noCache = rawOptions.noCache;
  }
  if (rawOptions.forceDirect !== undefined) {
    if (typeof rawOptions.forceDirect !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.forceDirect must be a boolean." };
    }
    out.forceDirect = rawOptions.forceDirect;
  }
  if (rawOptions.dryRun !== undefined) {
    if (typeof rawOptions.dryRun !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.dryRun must be a boolean." };
    }
    out.dryRun = rawOptions.dryRun;
  }
  if (rawOptions.idempotencyKey !== undefined) {
    if (typeof rawOptions.idempotencyKey !== "string" || !rawOptions.idempotencyKey.trim() || rawOptions.idempotencyKey.length > 256) {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.idempotencyKey must be a non-empty string (<= 256 chars)." };
    }
    out.idempotencyKey = rawOptions.idempotencyKey.trim();
  }
  if (rawOptions.estimatedSpendUsd !== undefined) {
    if (typeof rawOptions.estimatedSpendUsd !== "number" || !Number.isFinite(rawOptions.estimatedSpendUsd) || rawOptions.estimatedSpendUsd < 0) {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.estimatedSpendUsd must be a non-negative finite number." };
    }
    out.estimatedSpendUsd = rawOptions.estimatedSpendUsd;
  }
  if (rawOptions.tenantScope !== undefined) {
    if (typeof rawOptions.tenantScope !== "string" || !rawOptions.tenantScope.trim() || rawOptions.tenantScope.length > 128) {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.tenantScope must be a non-empty string (<= 128 chars)." };
    }
    const reqScope = rawOptions.tenantScope.trim();
    if (serverOpts.pinnedOrgId) {
      if (reqScope !== serverOpts.pinnedOrgId) {
        return {
          ok: false,
          status: 403,
          errorCode: "FORBIDDEN_TENANT_SCOPE",
          error: "Requested tenantScope does not match sidecar's pinned orgId.",
        };
      }
      out.tenantScope = serverOpts.pinnedOrgId;
    } else if (!serverOpts.allowClientTenantScope) {
      return {
        ok: false,
        status: 403,
        errorCode: "FORBIDDEN_TENANT_SCOPE",
        error: "Caller-selected tenantScope is disabled on this sidecar (pin --org-id or enable allowClientTenantScope).",
      };
    } else {
      out.tenantScope = reqScope;
    }
  } else if (serverOpts.pinnedOrgId) {
    out.tenantScope = serverOpts.pinnedOrgId;
  }
  if (rawOptions.allowBrowserFallback !== undefined) {
    if (typeof rawOptions.allowBrowserFallback !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.allowBrowserFallback must be a boolean." };
    }
    out.allowBrowserFallback = rawOptions.allowBrowserFallback;
  } else if (serverOpts.defaultAllowBrowserFallback !== undefined) {
    out.allowBrowserFallback = serverOpts.defaultAllowBrowserFallback;
  }
  if (rawOptions.autoHeal !== undefined) {
    if (typeof rawOptions.autoHeal !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.autoHeal must be a boolean." };
    }
    out.autoHeal = rawOptions.autoHeal;
  }
  if (rawOptions.compactForLlm !== undefined) {
    if (typeof rawOptions.compactForLlm !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.compactForLlm must be a boolean." };
    }
    out.compactForLlm = rawOptions.compactForLlm;
  }
  if (rawOptions.debug !== undefined) {
    if (typeof rawOptions.debug !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.debug must be a boolean." };
    }
    out.debug = serverOpts.allowDebugDiagnostics ? rawOptions.debug : false;
  }
  if (rawOptions.offline !== undefined) {
    if (typeof rawOptions.offline !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.offline must be a boolean." };
    }
    out.offline = serverOpts.pinnedOffline ? true : rawOptions.offline;
  } else if (serverOpts.pinnedOffline) {
    out.offline = true;
  }

  // Server-controlled CDP & authenticated-DOM capabilities (disabled by default)
  if (
    rawOptions.cdpUrl !== undefined ||
    rawOptions.reuseExistingPage !== undefined ||
    rawOptions.allowAuthenticatedDomMutation !== undefined
  ) {
    if (!serverOpts.allowCdp) {
      return {
        ok: false,
        status: 403,
        errorCode: "CDP_DISABLED",
        error:
          "Caller-selected CDP attachment and authenticated DOM mutations are disabled on this sidecar (start with allowCdp: true / --allow-cdp to opt in).",
      };
    }
  }
  if (rawOptions.cdpUrl !== undefined) {
    if (typeof rawOptions.cdpUrl !== "string" || !rawOptions.cdpUrl.trim()) {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.cdpUrl must be a non-empty string." };
    }
    out.cdpUrl = rawOptions.cdpUrl.trim();
  }
  if (rawOptions.reuseExistingPage !== undefined) {
    if (typeof rawOptions.reuseExistingPage !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.reuseExistingPage must be a boolean." };
    }
    out.reuseExistingPage = rawOptions.reuseExistingPage;
  }
  if (rawOptions.allowAuthenticatedDomMutation !== undefined) {
    if (typeof rawOptions.allowAuthenticatedDomMutation !== "boolean") {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.allowAuthenticatedDomMutation must be a boolean." };
    }
    out.allowAuthenticatedDomMutation = rawOptions.allowAuthenticatedDomMutation;
  }
  if (rawOptions.writePolicy !== undefined) {
    if (!isPlainObject(rawOptions.writePolicy)) {
      return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.writePolicy must be an object." };
    }
    const wp: NonNullable<RunOptions["writePolicy"]> = {};
    if (rawOptions.writePolicy.maxWritesPerDay !== undefined) {
      if (typeof rawOptions.writePolicy.maxWritesPerDay !== "number" || !Number.isInteger(rawOptions.writePolicy.maxWritesPerDay) || rawOptions.writePolicy.maxWritesPerDay < 0) {
        return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.writePolicy.maxWritesPerDay must be a non-negative integer." };
      }
      wp.maxWritesPerDay = rawOptions.writePolicy.maxWritesPerDay;
    }
    if (rawOptions.writePolicy.maxAmountUsdPerDay !== undefined) {
      if (typeof rawOptions.writePolicy.maxAmountUsdPerDay !== "number" || !Number.isFinite(rawOptions.writePolicy.maxAmountUsdPerDay) || rawOptions.writePolicy.maxAmountUsdPerDay < 0) {
        return { ok: false, status: 400, errorCode: "INVALID_PARAMS", error: "options.writePolicy.maxAmountUsdPerDay must be a non-negative finite number." };
      }
      wp.maxAmountUsdPerDay = rawOptions.writePolicy.maxAmountUsdPerDay;
    }
    out.writePolicy = wp;
  }

  return { ok: true, options: out };
}

/**
 * Starts a stateless loopback-only HTTP sidecar for non-JS stacks (Python Playwright, Go, Java, Ruby)
 * inside a local workstation or AWS VPC container.
 *
 * Security invariants:
 * - Strictly binds ONLY to `127.0.0.1` or `::1` (hard-throws on `0.0.0.0` or non-loopback hosts)
 * - DNS-rebinding protection: rejects any Host header not strictly matching loopback + bound port (403)
 * - Browser CSRF protection: rejects ANY request carrying an `Origin` header (403)
 * - Optional constant-time Bearer token auth (`token` or `WEBRAIL_SIDECAR_TOKEN`) (401); blank tokens throw
 * - Server-controlled tenantScope & CDP capabilities (fail-closed by default)
 * - Bounded concurrency (`maxConcurrentRuns`), strict 1 MiB body limit (413), strict `application/json` (415)
 * - Zero internal stack traces or filesystem paths leaked in HTTP responses
 */
export async function startLocalSidecarServer(
  opts: LocalSidecarOptions = {},
): Promise<LocalSidecarHandle> {
  const host = assertLoopbackSidecarHost(opts.host);
  const requestedPort = opts.port ?? 8787;
  if (!Number.isInteger(requestedPort) || requestedPort < 0 || requestedPort > 65535) {
    throw new Error(`SIDECAR_PORT_INVALID: Invalid port "${String(opts.port)}" (must be integer 0..65535).`);
  }

  let effectiveToken: string | undefined;
  if (opts.token !== undefined) {
    const trimmed = opts.token.trim();
    if (!trimmed) {
      throw new Error("SIDECAR_TOKEN_INVALID: Explicit sidecar token cannot be blank.");
    }
    effectiveToken = trimmed;
  } else if (process.env.WEBRAIL_SIDECAR_TOKEN !== undefined) {
    const trimmed = process.env.WEBRAIL_SIDECAR_TOKEN.trim();
    if (!trimmed) {
      throw new Error("SIDECAR_TOKEN_INVALID: WEBRAIL_SIDECAR_TOKEN cannot be blank.");
    }
    effectiveToken = trimmed;
  }
  const expectedTokenDigest = effectiveToken ? sha256Digest(effectiveToken) : null;
  const authMode: "bearer" | "none" = expectedTokenDigest ? "bearer" : "none";

  const maxConcurrentRuns = Math.max(
    1,
    Math.min(Math.floor(opts.maxConcurrentRuns ?? DEFAULT_MAX_CONCURRENT_RUNS), 128),
  );
  const allowClientTenantScope = opts.allowClientTenantScope === true;
  const allowCdp = opts.allowCdp === true;
  const allowDebugDiagnostics = opts.allowDebugDiagnostics === true;

  const vault =
    opts.vault ??
    (opts.vaultPath
      ? new LocalBlindVault({
          vaultPath: path.resolve(opts.vaultPath),
          passphrase: opts.vaultPassphrase,
        })
      : new LocalBlindVault({ passphrase: opts.vaultPassphrase }));

  const client = new WebRailClient({
    registryDir: opts.registryDir,
    registryUrl: opts.registryUrl ?? "",
    apiKey: opts.apiKey,
    autoLearnOnMiss: opts.autoLearnOnMiss ?? false,
    vault,
  });
  if (opts.orgId) {
    client.registry.setScope({ orgId: opts.orgId });
  }

  let boundPort = requestedPort;
  let allowedHosts = new Set<string>();
  let activeRuns = 0;

  const updateAllowedHosts = (port: number) => {
    boundPort = port;
    allowedHosts = new Set<string>([
      `127.0.0.1:${port}`,
      `localhost:${port}`,
      `[::1]:${port}`,
    ]);
    if (port === 80) {
      allowedHosts.add("127.0.0.1");
      allowedHosts.add("localhost");
      allowedHosts.add("[::1]");
    }
  };

  const isAuthorized = (req: http.IncomingMessage): boolean => {
    if (!expectedTokenDigest) return true;
    const rawAuth = req.headers.authorization;
    if (typeof rawAuth !== "string") return false;
    const m = /^Bearer ([^\s]+)$/i.exec(rawAuth.trim());
    if (!m || !m[1]) return false;
    const providedDigest = sha256Digest(m[1]);
    return crypto.timingSafeEqual(expectedTokenDigest, providedDigest);
  };

  const server = http.createServer(async (req, res) => {
    try {
      // 1) DNS-Rebinding Protection: strict Host header allowlist matching exact bound port
      const rawHostHeader = req.headers.host;
      if (
        typeof rawHostHeader !== "string" ||
        !allowedHosts.has(rawHostHeader.trim().toLowerCase())
      ) {
        sendJson(res, 403, {
          ok: false,
          errorCode: "FORBIDDEN_HOST",
          error: "Host header rejected by loopback DNS-rebinding protection.",
        });
        return;
      }

      // 2) Browser CSRF Protection: reject ANY request carrying an Origin header
      if (req.headers.origin !== undefined) {
        sendJson(res, 403, {
          ok: false,
          errorCode: "FORBIDDEN_ORIGIN",
          error: "Browser Origin headers are forbidden on the local sidecar.",
        });
        return;
      }

      const hostForUrl = host === "::1" ? "[::1]" : host;
      let urlObj: URL;
      try {
        urlObj = new URL(req.url ?? "/", `http://${hostForUrl}:${boundPort}`);
      } catch {
        sendJson(res, 400, {
          ok: false,
          errorCode: "INVALID_URL",
          error: "Malformed request URL.",
        });
        return;
      }

      const method = (req.method ?? "GET").toUpperCase();
      const pathname = urlObj.pathname;

      // 3) GET /health (liveness check; strictly Host + Origin guarded above)
      if (pathname === "/health") {
        if (method !== "GET") {
          sendJson(
            res,
            405,
            { ok: false, errorCode: "METHOD_NOT_ALLOWED", error: "Use GET /health." },
            { allow: "GET" },
          );
          return;
        }
        sendJson(res, 200, {
          ok: true,
          version: PACKAGE_VERSION,
          host,
          port: boundPort,
        });
        return;
      }

      // 4) Constant-time Bearer auth on all /v1/* endpoints when token is configured
      if (!isAuthorized(req)) {
        sendJson(
          res,
          401,
          {
            ok: false,
            errorCode: "UNAUTHORIZED",
            error: "Missing or invalid Bearer token.",
          },
          { "www-authenticate": "Bearer" },
        );
        return;
      }

      // 5) GET /v1/discover
      if (pathname === "/v1/discover") {
        if (method !== "GET") {
          sendJson(
            res,
            405,
            { ok: false, errorCode: "METHOD_NOT_ALLOWED", error: "Use GET /v1/discover." },
            { allow: "GET" },
          );
          return;
        }
        const domain = urlObj.searchParams.get("domain")?.trim() || undefined;
        const intent = urlObj.searchParams.get("intent")?.trim() || undefined;
        const query = urlObj.searchParams.get("query")?.trim() || undefined;
        const reqOrgId = urlObj.searchParams.get("orgId")?.trim() || undefined;
        const rawLimit = urlObj.searchParams.get("limit")?.trim() || undefined;

        if (reqOrgId) {
          if (opts.orgId) {
            if (reqOrgId !== opts.orgId) {
              sendJson(res, 403, {
                ok: false,
                errorCode: "FORBIDDEN_ORG_SCOPE",
                error: "Requested orgId does not match sidecar's pinned orgId.",
              });
              return;
            }
          } else if (!allowClientTenantScope) {
            sendJson(res, 403, {
              ok: false,
              errorCode: "FORBIDDEN_ORG_SCOPE",
              error:
                "Caller-selected orgId is disabled on this sidecar (pin --org-id or enable allowClientTenantScope).",
            });
            return;
          }
        }

        let limit = DEFAULT_DISCOVER_LIMIT;
        if (rawLimit !== undefined) {
          const parsedLimit = Number(rawLimit);
          if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > MAX_DISCOVER_LIMIT) {
            sendJson(res, 400, {
              ok: false,
              errorCode: "INVALID_PARAMS",
              error: `Query parameter limit must be an integer between 1 and ${MAX_DISCOVER_LIMIT}.`,
            });
            return;
          }
          limit = parsedLimit;
        }

        const effectiveOrgId = opts.orgId ?? reqOrgId;
        let matches = client.registry
          .list({ domain, intent, orgId: effectiveOrgId })
          .sort((a, b) => a.id.localeCompare(b.id));

        if (query) {
          const tokens = query
            .toLowerCase()
            .split(/[\s/_-]+/)
            .filter(Boolean);
          matches = matches.filter((bp) => {
            const hay = `${bp.id} ${bp.domain} ${bp.intent} ${bp.description}`.toLowerCase();
            return tokens.every((t) => hay.includes(t));
          });
        }

        const totalMatches = matches.length;
        const blueprints = matches.slice(0, limit).map(serializeDiscoverBlueprint);
        sendJson(res, 200, {
          ok: true,
          count: blueprints.length,
          totalMatches,
          blueprints,
        });
        return;
      }

      // 6) POST /v1/run
      if (pathname === "/v1/run") {
        if (method !== "POST") {
          sendJson(
            res,
            405,
            { ok: false, errorCode: "METHOD_NOT_ALLOWED", error: "Use POST /v1/run." },
            { allow: "POST" },
          );
          return;
        }

        if (activeRuns >= maxConcurrentRuns) {
          sendJson(
            res,
            503,
            {
              ok: false,
              errorCode: "SIDECAR_OVERLOADED",
              error: "Sidecar concurrency limit reached; retry shortly.",
            },
            { "retry-after": "1" },
          );
          return;
        }

        let body: Record<string, unknown>;
        try {
          body = await readJsonBodyStrict(req);
        } catch (err) {
          if (err instanceof BodyReadError) {
            const closeConn = err.status === 413 || err.status === 408;
            sendJson(
              res,
              err.status,
              { ok: false, errorCode: err.errorCode, error: err.message },
              closeConn ? { connection: "close" } : {},
            );
            if (closeConn) {
              req.resume();
              res.once("finish", () => {
                const t = setTimeout(() => {
                  if (!req.destroyed) req.destroy();
                }, 150);
                t.unref();
              });
            }
            return;
          }
          sendJson(res, 400, {
            ok: false,
            errorCode: "INVALID_JSON",
            error: "Invalid JSON request body.",
          });
          return;
        }

        const domain = typeof body.domain === "string" ? body.domain.trim() : "";
        const intent = typeof body.intent === "string" ? body.intent.trim() : "";
        if (!domain || domain.length > 253) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "INVALID_PARAMS",
            error: "Field `domain` must be a non-empty string.",
          });
          return;
        }
        if (!intent || intent.length > 80) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "INVALID_PARAMS",
            error: "Field `intent` must be a non-empty string.",
          });
          return;
        }

        // Validate params object & run Zero-PCI BEFORE narrowing types
        const rawParams = body.params === undefined ? {} : body.params;
        if (!isPlainObject(rawParams)) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "INVALID_PARAMS",
            error: "Field `params` must be a JSON object.",
          });
          return;
        }
        try {
          assertZeroPciParams(rawParams);
        } catch (err) {
          sendJson(res, 400, {
            ok: false,
            blueprintId: `${domain}/${intent}`,
            version: 0,
            actionKind: "read",
            mode: "direct",
            healed: false,
            latencyMs: 0,
            llmTokensUsed: 0,
            estimatedCostUsd: 0,
            items: [],
            errorCode: "ZERO_PCI_BLOCKED",
            error: sanitizeOperationalText(
              err instanceof Error ? err.message : "Payment card data is blocked by Zero-PCI policy.",
            ),
            remoteRequestSent: false,
            recoveryHint: "Remove raw payment card data and use checkoutHandoff for payment.",
          });
          return;
        }

        const safeParams: ParamsMap = {};
        for (const [k, v] of Object.entries(rawParams)) {
          if (v === undefined) continue;
          if (typeof v !== "string" && typeof v !== "number" && typeof v !== "boolean") {
            sendJson(res, 400, {
              ok: false,
              errorCode: "INVALID_PARAMS",
              error: `Parameter "${k}" must be a string, number, or boolean.`,
            });
            return;
          }
          if (typeof v === "number" && !Number.isFinite(v)) {
            sendJson(res, 400, {
              ok: false,
              errorCode: "INVALID_PARAMS",
              error: `Parameter "${k}" must be a finite number.`,
            });
            return;
          }
          safeParams[k] = v;
        }

        const safeOptsRes = extractSafeRunOptions(body.options, {
          pinnedOrgId: opts.orgId,
          allowClientTenantScope,
          allowCdp,
          allowDebugDiagnostics,
          pinnedOffline: opts.offline,
          defaultAllowBrowserFallback: opts.defaultAllowBrowserFallback,
        });
        if (!safeOptsRes.ok) {
          sendJson(res, safeOptsRes.status, {
            ok: false,
            errorCode: safeOptsRes.errorCode,
            error: safeOptsRes.error,
          });
          return;
        }

        activeRuns++;
        try {
          const runResult = await client.run(domain, intent, safeParams, safeOptsRes.options);
          const sanitized = sanitizeRunResultForSidecar(
            runResult,
            allowDebugDiagnostics && safeOptsRes.options.debug === true,
          );
          sendJson(res, mapRunResultStatusCode(sanitized), sanitized);
        } finally {
          activeRuns = Math.max(0, activeRuns - 1);
        }
        return;
      }

      sendJson(res, 404, {
        ok: false,
        errorCode: "NOT_FOUND",
        error: "Endpoint not found.",
      });
    } catch {
      // Never expose internal stack traces or raw exception details over HTTP
      sendJson(res, 500, {
        ok: false,
        errorCode: "INTERNAL_ERROR",
        error: "Internal sidecar error.",
      });
    }
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      server.off("listening", onListening);
      reject(err);
    };
    const onListening = () => {
      server.off("error", onError);
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("SIDECAR_BIND_FAILED: Unable to resolve bound port."));
        return;
      }
      updateAllowedHosts(addr.port);
      resolve();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(requestedPort, host);
  });

  const urlHost = host === "::1" ? "[::1]" : host;
  const url = `http://${urlHost}:${boundPort}`;

  let closePromise: Promise<void> | null = null;
  const close = () => {
    if (!closePromise) {
      closePromise = new Promise<void>((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeIdleConnections === "function") {
          server.closeIdleConnections();
        }
      });
    }
    return closePromise;
  };

  return {
    server,
    client,
    host,
    port: boundPort,
    url,
    authMode,
    close,
  };
}
