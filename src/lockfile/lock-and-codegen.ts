import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { z } from "zod";
import { WEBRAIL } from "../config/own-command.js";
import { withExclusiveFileLock } from "../config/user-config.js";
import { estimateRunSavings } from "../config/local-stats.js";
import type { Blueprint } from "../schema/blueprint.js";
import { normalizeDomain, type BlueprintRegistry } from "../registry/store.js";
import type { RemoteSyncHooks, WebRailRunner } from "../engine/runner.js";
import { estimateTokens } from "../engine/public-fetch.js";
import { VcrFixtureStore } from "../engine/vcr.js";
import { isEffectiveWriteBlueprint } from "../engine/safety-policy.js";
import { assertPathWithinRoot } from "../policy/policy-engine.js";
import { loadProjectTools, resolveProjectToolByDomainOrName } from "./promoter.js";
import {
  buildDomainNamespaceMap,
  buildIntentMethodMap,
  domainToNamespace,
  intentToMethod,
} from "./typed-client.js";

export const LockedActionEntrySchema = z.object({
  version: z.number().int().min(1),
  actionKind: z.enum(["read", "write"]),
  visibility: z.enum(["public", "private"]),
  contractHash: z.string().min(1).max(64),
  requiredInputs: z.array(z.string()),
  outputFields: z.array(z.string()),
  preferredMode: z.enum(["direct", "browser"]),
});

export const WebRailLockfileSchema = z.object({
  lockfileVersion: z.literal(1),
  generatedAt: z.string(),
  actions: z.record(z.string().min(3), LockedActionEntrySchema),
});

export type LockedActionEntry = z.infer<typeof LockedActionEntrySchema>;
export type WebRailLockfile = z.infer<typeof WebRailLockfileSchema>;

/**
 * Strictly parses and validates an existing `webrail.lock` file fail-closed
 * before any tool, lockfile, or declaration mutation touches disk.
 */
export function parseLockfileStrict(filePath: string): WebRailLockfile {
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(filePath, "utf-8"));
  } catch (err) {
    throw new Error(
      `LOCKFILE_INVALID: Malformed webrail.lock JSON (${err instanceof Error ? err.message : String(err)}). Repair or remove webrail.lock before continuing.`,
    );
  }
  const parsed = WebRailLockfileSchema.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const issuePath = issue?.path?.join(".") || "root";
    throw new Error(
      `LOCKFILE_INVALID: Invalid webrail.lock schema at "${issuePath}" (${issue?.message ?? "malformed entry"}). Repair or remove webrail.lock before continuing.`,
    );
  }
  return parsed.data;
}

export function computeContractHash(bp: Blueprint): string {
  const rawFields = bp.tier1_http?.fields ?? bp.tier2_dom?.fields ?? {};
  // Include field transforms & input default presence so contract type/optionality changes invalidate hash (7.1)
  const fields = Object.entries(rawFields)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, rule]) => [k, rule.transform]);
  const inputs = Object.entries(bp.inputs)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => [k, v.type, v.required, v.default !== undefined]);
  const payload = JSON.stringify({
    id: bp.id,
    actionKind: bp.actionKind,
    effectiveActionKind: isEffectiveWriteBlueprint(bp) ? "write" : "read",
    inputs,
    fields,
    outputContract: bp.outputContract,
  });
  return crypto.createHash("sha256").update(payload).digest("hex").slice(0, 16);
}

export function generateLockfile(blueprints: Blueprint[]): WebRailLockfile {
  const sorted = [...blueprints].sort((a, b) => a.id.localeCompare(b.id));
  const actions: Record<string, LockedActionEntry> = {};

  for (const bp of sorted) {
    const outputFields = Object.keys(
      bp.tier1_http?.fields ?? bp.tier2_dom?.fields ?? {},
    ).sort();
    const requiredInputs = Object.entries(bp.inputs)
      .filter(([, def]) => def.required)
      .map(([k]) => k)
      .sort();
    actions[bp.id] = {
      version: bp.version,
      actionKind: bp.actionKind,
      visibility: bp.visibility,
      contractHash: computeContractHash(bp),
      requiredInputs,
      outputFields,
      preferredMode: bp.telemetry.preferredMode,
    };
  }

  return {
    lockfileVersion: 1,
    generatedAt: new Date().toISOString(),
    actions,
  };
}

export function writeLockfile(
  filePath: string,
  blueprints: Blueprint[],
): WebRailLockfile {
  const lock = generateLockfile(blueprints);
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmp = `${resolved}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(lock, null, 2) + "\n", "utf-8");
  fs.renameSync(tmp, resolved);
  return lock;
}

function mapParamTypeToTs(t: "string" | "number" | "boolean"): string {
  return t;
}

function mapFieldTransformToTs(transform: string, guaranteed = false): string {
  if (transform === "number" || transform === "price") return guaranteed ? "number" : "number | null";
  if (transform === "boolean") return guaranteed ? "boolean" : "boolean | null";
  return guaranteed ? "string" : "string | null";
}

/**
 * Generates strict TypeScript definitions (`.webrail/generated.d.ts`) from active blueprints
 * (plus any preserved locked entries not locally cached) so developers get full autocomplete
 * and compile-time contract checks inside their repo.
 */
export function generateTypeScriptTypes(
  blueprints: Blueprint[],
  lockedFallbacks?: Record<string, LockedActionEntry>,
): string {
  const sorted = [...blueprints].sort((a, b) => a.id.localeCompare(b.id));
  const coveredIds = new Set(sorted.map((b) => b.id));
  const fallbackEntries = Object.entries(lockedFallbacks ?? {})
    .filter(([id]) => !coveredIds.has(id) && id.includes("/"))
    .sort(([a], [b]) => a.localeCompare(b));

  const lines: string[] = [
    "/* Auto-generated by `webrail codegen`. Do not edit manually. */",
    'import type { RunOptions, RunResult } from "webrail";',
    "",
    "export interface WebRailActionContracts {",
  ];

  for (const bp of sorted) {
    const isWrite = isEffectiveWriteBlueprint(bp);
    const inputFields = Object.entries(bp.inputs)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, def]) => {
        // Required write inputs are ALWAYS mandatory in TypeScript types regardless of default (2.1)
        const opt = def.required && (isWrite || def.default === undefined) ? "" : "?";
        return `${JSON.stringify(k)}${opt}: ${mapParamTypeToTs(def.type)};`;
      });

    const rawFields = bp.tier1_http?.fields ?? bp.tier2_dom?.fields ?? {};
    const requiredOutputFields = new Set(bp.outputContract?.requiredFields ?? []);
    // Only emit non-optional / non-nullable types when minFieldCoverage >= 1 guarantees every item has the field
    const fullFieldCoverage = (bp.outputContract?.minFieldCoverage ?? 0) >= 1;
    const itemFields = Object.entries(rawFields)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, rule]) => {
        const isGuaranteed = fullFieldCoverage && requiredOutputFields.has(k);
        return `${JSON.stringify(k)}${isGuaranteed ? "" : "?"}: ${mapFieldTransformToTs(rule.transform, isGuaranteed)};`;
      });

    lines.push(`  ${JSON.stringify(bp.id)}: {`);
    lines.push(`    domain: ${JSON.stringify(bp.domain)};`);
    lines.push(`    intent: ${JSON.stringify(bp.intent)};`);
    lines.push(`    actionKind: ${JSON.stringify(bp.actionKind)};`);
    lines.push(`    params: { ${inputFields.join(" ")} };`);
    lines.push(`    item: { ${itemFields.join(" ")} };`);
    lines.push("  };");
  }

  // Preserve declaration coverage for locked entries whose blueprints aren't in local cache
  for (const [id, entry] of fallbackEntries) {
    const slash = id.indexOf("/");
    const domain = id.slice(0, slash);
    const intent = id.slice(slash + 1);
    const inputFields = (entry.requiredInputs ?? [])
      .slice()
      .sort()
      .map((k) => `${JSON.stringify(k)}: string | number | boolean;`);
    const itemFields = (entry.outputFields ?? [])
      .slice()
      .sort()
      .map((k) => `${JSON.stringify(k)}?: string | number | boolean | null;`);
    lines.push(`  ${JSON.stringify(id)}: {`);
    lines.push(`    domain: ${JSON.stringify(domain)};`);
    lines.push(`    intent: ${JSON.stringify(intent)};`);
    lines.push(`    actionKind: ${JSON.stringify(entry.actionKind)};`);
    lines.push(`    params: { ${inputFields.join(" ")} };`);
    lines.push(`    item: { ${itemFields.join(" ")} };`);
    lines.push("  };");
  }

  lines.push("}");
  lines.push("");
  lines.push("export type WebRailActionId = keyof WebRailActionContracts;");
  lines.push("");
  lines.push("export interface TypedWebRailRunner {");
  lines.push("  runAction<K extends WebRailActionId>(");
  lines.push("    actionId: K,");
  lines.push('    params: WebRailActionContracts[K]["params"],');
  lines.push("    opts?: RunOptions,");
  lines.push(
    '  ): Promise<Omit<RunResult, "items"> & { items: WebRailActionContracts[K]["item"][] }>;',
  );
  lines.push("}");
  lines.push("");

  // Group actions by collision-free domain namespace for `createTypedClient<WebRailTypedClient>(runner)`
  const allDomains: string[] = [];
  for (const bp of sorted) {
    allDomains.push(normalizeDomain(bp.domain));
  }
  for (const [id] of fallbackEntries) {
    const slash = id.indexOf("/");
    allDomains.push(normalizeDomain(id.slice(0, slash)));
  }
  const { domainToNs } = buildDomainNamespaceMap(allDomains);

  const byNs = new Map<
    string,
    Array<{ id: string; domain: string; intent: string; hasRequired: boolean }>
  >();
  for (const bp of sorted) {
    const normDom = normalizeDomain(bp.domain);
    const ns = domainToNs.get(normDom) ?? domainToNamespace(bp.domain);
    const isWrite = isEffectiveWriteBlueprint(bp);
    const hasRequired = Object.values(bp.inputs).some(
      (d) => d.required && (isWrite || d.default === undefined),
    );
    const list = byNs.get(ns) ?? [];
    list.push({ id: bp.id, domain: bp.domain, intent: bp.intent, hasRequired });
    byNs.set(ns, list);
  }
  for (const [id, entry] of fallbackEntries) {
    const slash = id.indexOf("/");
    const domain = id.slice(0, slash);
    const intent = id.slice(slash + 1);
    const normDom = normalizeDomain(domain);
    const ns = domainToNs.get(normDom) ?? domainToNamespace(domain);
    const list = byNs.get(ns) ?? [];
    list.push({
      id,
      domain,
      intent,
      hasRequired: (entry.requiredInputs?.length ?? 0) > 0,
    });
    byNs.set(ns, list);
  }

  lines.push("export interface WebRailTypedClient {");
  for (const [ns, entries] of Array.from(byNs.entries()).sort(([a], [b]) => a.localeCompare(b))) {
    lines.push(`  ${JSON.stringify(ns)}: {`);
    const { intentToMethodMap } = buildIntentMethodMap(entries.map((e) => e.intent));
    const seenMethods = new Set<string>();
    const sortedEntries = entries.slice().sort((a, b) => a.intent.localeCompare(b.intent));
    for (const item of sortedEntries) {
      const m = intentToMethodMap.get(item.intent) ?? intentToMethod(item.intent);
      if (seenMethods.has(m)) continue;
      seenMethods.add(m);
      const optParam = item.hasRequired ? "" : "?";
      lines.push(
        `    ${JSON.stringify(m)}(params${optParam}: WebRailActionContracts[${JSON.stringify(item.id)}]["params"], opts?: RunOptions): Promise<Omit<RunResult, "items"> & { items: WebRailActionContracts[${JSON.stringify(item.id)}]["item"][] }>;`,
      );
    }
    lines.push("  };");
  }
  lines.push("}");
  lines.push("");

  return lines.join("\n");
}

const MAX_PR_COMMENT_BYTES = 60_000;

function truncateUtf8Bytes(input: string, maxBytes: number): string {
  if (maxBytes <= 0) return "";
  if (Buffer.byteLength(input, "utf8") <= maxBytes) return input;
  let lo = 0;
  let hi = input.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (Buffer.byteLength(input.slice(0, mid), "utf8") <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  let cut = lo;
  if (cut > 0) {
    const lastCode = input.charCodeAt(cut - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      cut--;
    }
  }
  return input.slice(0, cut);
}

function pluralMd(count: number, singular: string, pluralForm?: string): string {
  return count === 1 ? singular : (pluralForm ?? `${singular}s`);
}

function sanitizeMarkdownInline(raw: unknown, maxLen = 280): string {
  const cleaned = String(raw ?? "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\u2014/g, "-")
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\]\s*\(/g, "] (")
    .replace(/[<>]/g, "")
    .replace(/`/g, "'")
    .replace(/\s+/g, " ")
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(1, maxLen - 3)).trimEnd()}...`;
}

function escapeMarkdownCell(raw: string): string {
  return sanitizeMarkdownInline(raw, 200).replace(/\|/g, "\\|");
}

function formatCompactMdTokens(tokens: number): string {
  const n = Math.max(0, Math.round(tokens));
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toLocaleString("en-US");
}

function formatActionStatusLabel(status: LockCheckActionDetail["status"]): string {
  if (status === "pass") return "PASS";
  if (status === "missing") return "MISSING";
  if (status === "drifted") return "DRIFTED";
  if (status === "downgraded") return "DOWNGRADED";
  return "FAIL";
}

function formatActionFixtureLabel(action: LockCheckActionDetail): string {
  const validReplayed =
    typeof action.fixtureReplayed === "number" &&
    Number.isFinite(action.fixtureReplayed) &&
    action.fixtureReplayed > 0
      ? Math.round(action.fixtureReplayed)
      : 0;
  if (action.fixtureStatus === "replayed") {
    const count = validReplayed > 0 ? validReplayed : 1;
    return `${count} replayed (0 net)`;
  }
  if (action.fixtureStatus === "failed") {
    return validReplayed > 0
      ? `replay failed (${validReplayed} replayed)`
      : "replay failed";
  }
  if (action.fixtureStatus === "skipped") {
    return "none recorded";
  }
  return "lock only";
}

function formatActionSavingsLabel(action: LockCheckActionDetail): string {
  if (
    typeof action.savedTokens === "number" &&
    Number.isFinite(action.savedTokens) &&
    action.savedTokens > 0 &&
    typeof action.savedUsd === "number" &&
    Number.isFinite(action.savedUsd) &&
    action.savedUsd >= 0
  ) {
    return `~${formatCompactMdTokens(action.savedTokens)} tok (~$${action.savedUsd.toFixed(2)})`;
  }
  return "-";
}

/**
 * Formats a `webrail check` result as GitHub-Flavored Markdown suitable for sticky PR comments
 * or `$GITHUB_STEP_SUMMARY` in GitHub Actions (capped at <= 60,000 UTF-8 bytes, sanitized inline fields).
 */
export function formatLockCheckMarkdown(res: LockCheckResult): string {
  const status = res.ok ? "PASS" : "FAIL";
  const elapsedMs =
    typeof res.elapsedMs === "number" && Number.isFinite(res.elapsedMs) && res.elapsedMs >= 0
      ? Math.round(res.elapsedMs)
      : 0;
  const totalChecked = Math.max(0, Math.round(Number(res.checked) || 0));
  const isOffline = res.offlineReplayed !== undefined;
  const isLive = !isOffline && (res.liveProbed !== undefined || res.liveFailures.length > 0);

  const missingCount = res.missing.length;
  const driftedCount = res.drifted.length;
  const downgradedCount = res.downgraded.length;
  const failedCount = res.liveFailures.length + (res.offlineFailures?.length ?? 0);
  const passedCount =
    res.actions && res.actions.length > 0
      ? res.actions.filter((a) => a.status === "pass").length
      : Math.max(0, totalChecked - missingCount - driftedCount - downgradedCount - failedCount);

  const summaryParts: string[] = [
    `${totalChecked} ${pluralMd(totalChecked, "contract")}`,
    `${passedCount} passed`,
  ];
  if (driftedCount > 0) summaryParts.push(`${driftedCount} drifted`);
  if (missingCount > 0) summaryParts.push(`${missingCount} missing`);
  if (downgradedCount > 0) summaryParts.push(`${downgradedCount} downgraded`);
  if (failedCount > 0) summaryParts.push(`${failedCount} failed`);
  summaryParts.push(`${elapsedMs}ms`);
  if (isOffline) {
    summaryParts.push("0 network", "0 browsers");
  } else if (isLive) {
    summaryParts.push("live probe");
  }

  const lines: string[] = [
    "<!-- webrail-contract-check -->",
    `### webrail Contract Check: ${status}`,
    "",
    summaryParts.join(" · "),
    "",
    "| Action | Status | Version | Fixture | Tokens / Cost Saved |",
    "| --- | --- | --- | --- | ---: |",
  ];

  let totalSavedTokens = 0;
  let totalSavedUsd = 0;
  let totalReplayed = 0;

  if (res.actions && res.actions.length > 0) {
    for (const action of res.actions) {
      const lockedVer =
        typeof action.lockedVersion === "number" && Number.isFinite(action.lockedVersion)
          ? action.lockedVersion
          : 1;
      const versionStr =
        typeof action.actualVersion === "number" &&
        Number.isFinite(action.actualVersion) &&
        action.actualVersion !== lockedVer
          ? `v${action.actualVersion} (locked v${lockedVer})`
          : `v${lockedVer}`;
      if (
        typeof action.fixtureReplayed === "number" &&
        Number.isFinite(action.fixtureReplayed) &&
        action.fixtureReplayed > 0
      ) {
        totalReplayed += Math.round(action.fixtureReplayed);
      } else if (action.fixtureStatus === "replayed") {
        totalReplayed += 1;
      }
      if (
        typeof action.savedTokens === "number" &&
        Number.isFinite(action.savedTokens) &&
        action.savedTokens > 0
      ) {
        totalSavedTokens += Math.round(action.savedTokens);
      }
      if (
        typeof action.savedUsd === "number" &&
        Number.isFinite(action.savedUsd) &&
        action.savedUsd > 0
      ) {
        totalSavedUsd += action.savedUsd;
      }
      lines.push(
        `| \`${escapeMarkdownCell(action.id)}\` | ${formatActionStatusLabel(action.status)} | ${escapeMarkdownCell(versionStr)} | ${escapeMarkdownCell(formatActionFixtureLabel(action))} | ${formatActionSavingsLabel(action)} |`,
      );
    }

    if (totalSavedTokens > 0) {
      const totalFixture =
        totalReplayed > 0
          ? `${totalReplayed} replayed (0 net)`
          : isOffline
            ? "offline"
            : "lock only";
      lines.push(
        `| **Total (${totalChecked} ${pluralMd(totalChecked, "contract")})** | **${status}** | - | ${totalFixture} | **~${formatCompactMdTokens(totalSavedTokens)} tok (~$${totalSavedUsd.toFixed(2)})** |`,
      );
    }
  } else {
    const syntheticRows: string[] = [];
    for (const id of res.missing) {
      syntheticRows.push(`| \`${escapeMarkdownCell(id)}\` | MISSING | - | - | - |`);
    }
    for (const d of res.drifted) {
      syntheticRows.push(`| \`${escapeMarkdownCell(d.id)}\` | DRIFTED | - | - | - |`);
    }
    for (const d of res.downgraded) {
      const verCell = `v${sanitizeMarkdownInline(d.actualVersion, 20)} (locked v${sanitizeMarkdownInline(d.lockedVersion, 20)})`;
      syntheticRows.push(
        `| \`${escapeMarkdownCell(d.id)}\` | DOWNGRADED | ${escapeMarkdownCell(verCell)} | - | - |`,
      );
    }
    for (const f of res.offlineFailures ?? []) {
      syntheticRows.push(`| \`${escapeMarkdownCell(f.id)}\` | FAIL | - | replay failed | - |`);
    }
    for (const f of res.liveFailures) {
      syntheticRows.push(`| \`${escapeMarkdownCell(f.id)}\` | FAIL | - | live probe failed | - |`);
    }
    if (syntheticRows.length > 0) {
      lines.push(...syntheticRows);
    } else {
      const fixtureSummary = isOffline
        ? `${Math.max(0, Math.round(Number(res.offlineReplayed) || 0))} replayed (0 net)`
        : "lock only";
      lines.push(
        `| ${totalChecked} locked ${pluralMd(totalChecked, "contract")} | ${status} | locked | ${fixtureSummary} | - |`,
      );
    }
  }

  if (res.missing.length > 0) {
    lines.push(
      "",
      "#### Missing Contracts",
      ...res.missing.map((id) => `- \`${sanitizeMarkdownInline(id, 160)}\``),
    );
  }
  if (res.drifted.length > 0) {
    lines.push(
      "",
      "#### Drifted Contracts",
      "",
      `Run \`${WEBRAIL} codegen\` after verifying upstream changes.`,
      "",
      ...res.drifted.map(
        (d) =>
          `- \`${sanitizeMarkdownInline(d.id, 160)}\`: expected \`${sanitizeMarkdownInline(d.expectedHash, 64)}\`, actual \`${sanitizeMarkdownInline(d.actualHash, 64)}\``,
      ),
    );
  }
  if (res.downgraded.length > 0) {
    lines.push(
      "",
      "#### Downgraded Contracts",
      ...res.downgraded.map(
        (d) =>
          `- \`${sanitizeMarkdownInline(d.id, 160)}\`: locked \`v${sanitizeMarkdownInline(d.lockedVersion, 20)}\`, actual \`v${sanitizeMarkdownInline(d.actualVersion, 20)}\``,
      ),
    );
  }
  if (res.liveFailures.length > 0) {
    lines.push(
      "",
      "#### Live Probe Failures",
      ...res.liveFailures.map(
        (f) => `- \`${sanitizeMarkdownInline(f.id, 160)}\`: ${sanitizeMarkdownInline(f.error, 320)}`,
      ),
    );
  }
  if (res.offlineFailures && res.offlineFailures.length > 0) {
    lines.push(
      "",
      "#### Offline VCR Failures",
      ...res.offlineFailures.map(
        (f) => `- \`${sanitizeMarkdownInline(f.id, 160)}\`: ${sanitizeMarkdownInline(f.error, 320)}`,
      ),
    );
  }

  const footer = isOffline
    ? "\nZero-network contract verification by [Webrail](https://webrail.dev) · `npx -y webrail check --offline`\n"
    : isLive
      ? "\nLive contract verification by [Webrail](https://webrail.dev) · `npx -y webrail check --live`\n"
      : "\nLockfile contract verification by [Webrail](https://webrail.dev) · `npx -y webrail check`\n";
  const body = lines.join("\n") + "\n";
  const combined = body + footer;
  if (Buffer.byteLength(combined, "utf8") <= MAX_PR_COMMENT_BYTES) {
    return combined;
  }
  const truncationNotice = "\n_Output truncated to fit GitHub PR comment limits._\n";
  const reservedBytes =
    Buffer.byteLength(footer, "utf8") + Buffer.byteLength(truncationNotice, "utf8");
  const maxBodyBytes = Math.max(200, MAX_PR_COMMENT_BYTES - reservedBytes);
  const sliced = truncateUtf8Bytes(body, maxBodyBytes);
  const lastNewline = sliced.lastIndexOf("\n");
  const cleanCut = lastNewline > 200 ? sliced.slice(0, lastNewline) : sliced;
  return `${cleanCut}${truncationNotice}${footer}`;
}

/** Alias for `formatLockCheckMarkdown`. */
export const formatCheckMarkdown = formatLockCheckMarkdown;

/**
 * Generates a ready-to-commit `.github/workflows/webrail-check.yml` GitHub Actions workflow
 * with job-scoped permissions, `--no-install`, failure fallback reporting, strict bot-user
 * sticky comment matching, and same-repo PR gating (fork-safe).
 */
export function generateGithubActionsWorkflow(): string {
  return [
    "name: webrail Contract Check",
    "",
    "on:",
    "  pull_request:",
    "  push:",
    "    branches: [main]",
    "",
    "jobs:",
    "  contract-check:",
    "    runs-on: ubuntu-latest",
    "    permissions:",
    "      contents: read",
    "      pull-requests: write",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - uses: actions/setup-node@v4",
    "        with:",
    "          node-version: 22",
    "      - run: npm ci",
    "      - name: Verify webrail lockfile & offline VCR fixtures",
    "        id: check",
    "        shell: bash",
    "        run: |",
    "          set -euo pipefail",
    "          set +e",
    "          npx --no-install webrail check --lock webrail.lock --offline --format markdown > webrail-check.md 2> webrail-check.err",
    "          status=$?",
    "          set -e",
    "          if [ ! -s webrail-check.md ]; then",
    '            err_tail="$(tail -n 20 webrail-check.err 2>/dev/null | tr \'`\' "\'" || true)"',
    "            {",
    "              printf '%s\\n' '<!-- webrail-contract-check -->'",
    "              printf '%s\\n' '### webrail Contract Check: FAIL'",
    "              printf '\\n'",
    "              printf 'Contract check exited with code %s without producing a report. Ensure `webrail` is installed in `package.json` (`npm ci`).\\n' \"$status\"",
    '              if [ -n "$err_tail" ]; then',
    "                printf '\\n'",
    "                printf '%s\\n' '```text'",
    '                printf \'%s\\n\' "$err_tail"',
    "                printf '%s\\n' '```'",
    "              fi",
    "            } > webrail-check.md",
    "          fi",
    '          cat webrail-check.md >> "$GITHUB_STEP_SUMMARY"',
    '          exit "$status"',
    "      - name: Post or update sticky PR comment",
    "        if: always() && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository",
    "        continue-on-error: true",
    "        uses: actions/github-script@v7",
    "        with:",
    "          script: |",
    "            const fs = require('node:fs');",
    "            const marker = '<!-- webrail-contract-check -->';",
    "            let raw = '';",
    "            if (fs.existsSync('webrail-check.md')) {",
    "              raw = fs.readFileSync('webrail-check.md', 'utf8').trim();",
    "            }",
    "            if (!raw) {",
    "              raw = `${marker}\\n### webrail Contract Check: FAIL\\n\\nContract check did not produce a report. Inspect the workflow run logs.`;",
    "            }",
    "            let body = raw.includes(marker) ? raw : `${marker}\\n${raw}`;",
    "            const maxBytes = 60000;",
    "            const notice = '\\n\\n_Output truncated to fit GitHub PR comment limits._';",
    "            if (Buffer.byteLength(body, 'utf8') > maxBytes) {",
    "              const budget = maxBytes - Buffer.byteLength(notice, 'utf8');",
    "              let lo = 0;",
    "              let hi = body.length;",
    "              while (lo < hi) {",
    "                const mid = (lo + hi + 1) >> 1;",
    "                if (Buffer.byteLength(body.slice(0, mid), 'utf8') <= budget) lo = mid;",
    "                else hi = mid - 1;",
    "              }",
    "              let cut = lo;",
    "              if (cut > 0) {",
    "                const code = body.charCodeAt(cut - 1);",
    "                if (code >= 0xd800 && code <= 0xdbff) cut--;",
    "              }",
    "              body = body.slice(0, cut) + notice;",
    "            }",
    "            const { owner, repo } = context.repo;",
    "            const issue_number = context.issue.number;",
    "            const comments = await github.paginate(github.rest.issues.listComments, {",
    "              owner,",
    "              repo,",
    "              issue_number,",
    "              per_page: 100,",
    "            });",
    "            const existing = comments.find((c) => c.user?.login === 'github-actions[bot]' && c.user?.type === 'Bot' && typeof c.body === 'string' && c.body.includes(marker));",
    "            if (existing) {",
    "              await github.rest.issues.updateComment({",
    "                owner,",
    "                repo,",
    "                comment_id: existing.id,",
    "                body,",
    "              });",
    "            } else {",
    "              await github.rest.issues.createComment({",
    "                owner,",
    "                repo,",
    "                issue_number,",
    "                body,",
    "              });",
    "            }",
    "",
  ].join("\n");
}

export function writeCodegenTypes(
  outPath: string,
  blueprints: Blueprint[],
  lockedFallbacks?: Record<string, LockedActionEntry>,
): { outPath: string; actionCount: number } {
  const dts = generateTypeScriptTypes(blueprints, lockedFallbacks);
  const resolved = path.resolve(outPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmp = `${resolved}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, dts, "utf-8");
  fs.renameSync(tmp, resolved);
  const coveredIds = new Set(blueprints.map((b) => b.id));
  const extraCount = Object.keys(lockedFallbacks ?? {}).filter((id) => !coveredIds.has(id)).length;
  return { outPath, actionCount: blueprints.length + extraCount };
}

export interface LockCheckActionDetail {
  id: string;
  status: "pass" | "missing" | "drifted" | "downgraded" | "failed";
  lockedVersion: number;
  actualVersion?: number;
  fixtureCount: number;
  fixtureReplayed: number;
  fixtureStatus: "replayed" | "skipped" | "failed" | "n/a";
  savedTokens?: number;
  savedUsd?: number;
  error?: string;
}

export interface LockCheckResult {
  ok: boolean;
  checked: number;
  missing: string[];
  drifted: Array<{ id: string; expectedHash: string; actualHash: string }>;
  downgraded: Array<{ id: string; lockedVersion: number; actualVersion: number }>;
  liveFailures: Array<{ id: string; error: string }>;
  liveProbed?: number;
  offlineReplayed?: number;
  offlineSkipped?: number;
  offlineFailures?: Array<{ id: string; error: string }>;
  elapsedMs?: number;
  actions?: LockCheckActionDetail[];
}

/**
 * Merges one or more newly compiled blueprints into the project's `webrail.lock`
 * and regenerates `.webrail/generated.d.ts` cleanly (only when inside a project dir).
 * Holds the same `.webrail/.promote.lock` as `promoteToProject`, validates malformed
 * lockfiles fail-closed, preserves unrelated project-only locks verbatim, and retains
 * `.webrail/tools/` declarations in `generated.d.ts`!
 */
export function pinBlueprintsInProject(
  blueprints: Blueprint[],
  registry: BlueprintRegistry,
  cwd = process.cwd(),
  opts?: { force?: boolean },
): { pinned: boolean; lockPath?: string; typesPath?: string; totalLocked: number } {
  const resolvedCwd = path.resolve(cwd);
  const lockPath = path.resolve(resolvedCwd, "webrail.lock");
  const pkgPath = path.resolve(resolvedCwd, "package.json");
  if (!opts?.force && !fs.existsSync(pkgPath) && !fs.existsSync(lockPath)) {
    return { pinned: false, totalLocked: 0 };
  }

  const webrailDir = path.resolve(resolvedCwd, ".webrail");
  const promoteLockPath = path.join(webrailDir, ".promote.lock");
  const typesPath = path.resolve(resolvedCwd, ".webrail", "generated.d.ts");
  assertPathWithinRoot(webrailDir, resolvedCwd);
  assertPathWithinRoot(promoteLockPath, resolvedCwd);
  assertPathWithinRoot(lockPath, resolvedCwd);
  assertPathWithinRoot(typesPath, resolvedCwd);

  return withExclusiveFileLock(promoteLockPath, () => {
    const existingLockActions: Record<string, LockedActionEntry> = {};
    if (fs.existsSync(lockPath)) {
      assertPathWithinRoot(lockPath, resolvedCwd);
      const parsed = parseLockfileStrict(lockPath);
      for (const [id, entry] of Object.entries(parsed.actions)) {
        existingLockActions[id] = entry;
      }
    }

    const projectToolsById = new Map<string, Blueprint>();
    for (const t of loadProjectTools(resolvedCwd)) {
      projectToolsById.set(t.blueprint.id, t.blueprint);
    }

    // Promoted `.webrail/tools/` versions ALWAYS take precedence over incoming registry
    // blueprints for the same blueprintId (matching `cli.ts` codegen and `checkLockfile`), so
    // `webrail init` / `pinBlueprintsInProject` never drifts `webrail.lock` against `.webrail/tools/`.
    const incomingById = new Map<string, Blueprint>();
    for (const bp of blueprints) {
      incomingById.set(bp.id, projectToolsById.get(bp.id) ?? bp);
    }

    const finalActions: Record<string, LockedActionEntry> = {};
    // Preserve all unrelated existing lockfile entries verbatim (never silently overwrite from registry)
    for (const [id, entry] of Object.entries(existingLockActions)) {
      if (incomingById.has(id)) continue;
      finalActions[id] = entry;
    }
    // Include any project tool not already in existingLockActions
    for (const [id, toolBp] of projectToolsById.entries()) {
      if (incomingById.has(id)) continue;
      if (!Object.prototype.hasOwnProperty.call(finalActions, id)) {
        const single = generateLockfile([toolBp]);
        if (single.actions[id]) {
          finalActions[id] = single.actions[id]!;
        }
      }
    }
    // Add/update newly pinned blueprints (with promoted `.webrail/tools/` taking precedence)
    if (incomingById.size > 0) {
      const incomingLock = generateLockfile(Array.from(incomingById.values()));
      for (const [id, entry] of Object.entries(incomingLock.actions)) {
        finalActions[id] = entry;
      }
    }

    const sortedActions = Object.fromEntries(
      Object.entries(finalActions).sort(([a], [b]) => a.localeCompare(b)),
    );
    const totalLocked = Object.keys(sortedActions).length;
    if (totalLocked === 0) {
      return { pinned: false, totalLocked: 0 };
    }

    const lock: WebRailLockfile = {
      lockfileVersion: 1,
      generatedAt: new Date().toISOString(),
      actions: sortedActions,
    };
    fs.mkdirSync(path.dirname(lockPath), { recursive: true });
    const tmpLock = `${lockPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmpLock, JSON.stringify(lock, null, 2) + "\n", "utf-8");
    assertPathWithinRoot(lockPath, resolvedCwd);
    fs.renameSync(tmpLock, lockPath);

    // Build full codegen blueprints + lockedFallbacks preserving BOTH .webrail/tools/ and unrelated lock entries
    const codegenBlueprints: Blueprint[] = [];
    const lockedFallbacks: Record<string, LockedActionEntry> = {};
    for (const [id, entry] of Object.entries(sortedActions)) {
      const localToolBp = projectToolsById.get(id);
      if (
        localToolBp &&
        localToolBp.version === entry.version &&
        computeContractHash(localToolBp) === entry.contractHash
      ) {
        codegenBlueprints.push(localToolBp);
        continue;
      }
      const inc = incomingById.get(id);
      if (
        inc &&
        inc.version === entry.version &&
        computeContractHash(inc) === entry.contractHash
      ) {
        codegenBlueprints.push(inc);
        continue;
      }
      const slash = id.indexOf("/");
      const regBp = slash > 0 ? registry.get(id.slice(0, slash), id.slice(slash + 1)) : null;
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
    return {
      pinned: true,
      lockPath,
      typesPath,
      totalLocked,
    };
  });
}

/**
 * CI Contract Guard (`webrail check`):
 * Verifies every action pinned in `webrail.lock` against the registry contract hashes,
 * optionally runs offline VCR replay checks (`--offline`, 0 network calls),
 * or executes live read-only smoke probes (`--live`).
 */
export async function checkLockfile(
  lockfilePath: string,
  registry: BlueprintRegistry,
  opts?: {
    liveProbe?: boolean;
    offlineReplay?: boolean;
    fixturesDir?: string;
    runner?: WebRailRunner;
    maxLiveProbes?: number;
    syncHooks?: RemoteSyncHooks;
  },
): Promise<LockCheckResult> {
  if (opts?.offlineReplay && opts?.liveProbe) {
    throw new Error(
      "CONFLICTING_FLAGS: --offline and --live cannot be combined in `webrail check`.",
    );
  }
  if (!fs.existsSync(lockfilePath)) {
    throw new Error(`Lockfile not found at ${lockfilePath}. Run \`webrail codegen\` first.`);
  }
  const lock = JSON.parse(
    fs.readFileSync(lockfilePath, "utf-8"),
  ) as WebRailLockfile;

  const startedAt = performance.now();
  const missing: string[] = [];
  const drifted: Array<{ id: string; expectedHash: string; actualHash: string }> = [];
  const downgraded: Array<{ id: string; lockedVersion: number; actualVersion: number }> = [];
  const liveFailures: Array<{ id: string; error: string }> = [];
  const offlineFailures: Array<{ id: string; error: string }> = [];
  const actions: LockCheckActionDetail[] = [];
  let offlineReplayed = 0;
  let offlineSkipped = 0;
  const lockProjectDir = path.dirname(path.resolve(lockfilePath));
  const resolvedFixturesDir =
    opts?.fixturesDir ?? path.resolve(lockProjectDir, ".webrail", "fixtures");
  const vcrStore = opts?.offlineReplay ? new VcrFixtureStore(resolvedFixturesDir) : undefined;

  const entries = Object.entries(lock.actions);
  let liveProbed = 0;
  const maxLive = opts?.maxLiveProbes ?? 5;

  // Pre-pull any locked blueprints missing from local cache in parallel batches (strictly disabled in --offline mode!)
  if (!opts?.offlineReplay && opts?.syncHooks?.pull) {
    const pullFn = opts.syncHooks.pull;
    const missingLocally = entries
      .map(([id]) => {
        const slash = id.indexOf("/");
        return {
          id,
          domain: slash > 0 ? id.slice(0, slash) : id,
          intent: slash > 0 ? id.slice(slash + 1) : "",
        };
      })
      .filter(
        (e) =>
          !resolveProjectToolByDomainOrName(e.domain, e.intent, lockProjectDir)?.blueprint &&
          !registry.get(e.domain, e.intent),
      );
    for (let i = 0; i < missingLocally.length; i += 8) {
      const batch = missingLocally.slice(i, i + 8);
      const pulled = await Promise.all(
        batch.map((m) => pullFn(m.domain, m.intent).catch(() => null)),
      );
      for (const bp of pulled) {
        if (bp) {
          try {
            registry.save(bp);
          } catch {
            // ignore read-only cache dir
          }
        }
      }
    }
  }

  for (const [id, locked] of entries) {
    const slash = id.indexOf("/");
    const domain = slash > 0 ? id.slice(0, slash) : id;
    const intent = slash > 0 ? id.slice(slash + 1) : "";
    let bp =
      resolveProjectToolByDomainOrName(domain, intent, lockProjectDir)?.blueprint ??
      registry.get(domain, intent);
    if (!bp && !opts?.offlineReplay && opts?.syncHooks?.pull) {
      const pulled = await opts.syncHooks.pull(domain, intent).catch(() => null);
      if (pulled) {
        bp = pulled;
      }
    }
    if (!bp) {
      missing.push(id);
      actions.push({
        id,
        status: "missing",
        lockedVersion: locked.version,
        fixtureCount: 0,
        fixtureReplayed: 0,
        fixtureStatus: "n/a",
        error: "Blueprint not found in local registry or project tools.",
      });
      continue;
    }

    let actionStatus: LockCheckActionDetail["status"] = "pass";
    let actionError: string | undefined;
    if (bp.version < locked.version) {
      downgraded.push({
        id,
        lockedVersion: locked.version,
        actualVersion: bp.version,
      });
      actionStatus = "downgraded";
    }
    const actualHash = computeContractHash(bp);
    if (actualHash !== locked.contractHash) {
      drifted.push({
        id,
        expectedHash: locked.contractHash,
        actualHash,
      });
      actionStatus = "drifted";
    }

    let fixtureCount = 0;
    let fixtureReplayed = 0;
    let fixtureStatus: LockCheckActionDetail["fixtureStatus"] = "n/a";
    let savedTokensTotal = 0;
    let savedUsdTotal = 0;

    if (opts?.offlineReplay && opts.runner && vcrStore) {
      const fixtures = vcrStore.listForAction(bp.domain, bp.intent);
      fixtureCount = fixtures.length;
      if (fixtures.length === 0) {
        offlineSkipped++;
        fixtureStatus = "skipped";
      } else {
        let hadOfflineFailure = false;
        for (const fix of fixtures) {
          const replayParams = fix.params ?? (() => {
            const defaults: Record<string, string | number | boolean> = {};
            for (const [k, def] of Object.entries(bp.inputs)) {
              if (def.default !== undefined) defaults[k] = def.default;
            }
            return defaults;
          })();
          const replayRes = await opts.runner.run(
            bp.domain,
            bp.intent,
            replayParams,
            {
              limit: fix.limit || 5,
              vcrMode: "replay",
              fixturesDir: resolvedFixturesDir,
              allowBrowserFallback: false,
              autoHeal: false,
              noCache: true,
              offline: true,
              cwd: lockProjectDir,
            },
          );
          if (replayRes.ok) {
            offlineReplayed++;
            fixtureReplayed++;
            const outputTokens = estimateTokens(JSON.stringify(replayRes.items ?? []));
            const est = estimateRunSavings({
              mode: "direct",
              vcrReplay: true,
              latencyMs: replayRes.latencyMs,
              outputTokens,
            });
            if (est.counted) {
              savedTokensTotal += est.savedTokens;
              savedUsdTotal += est.savedUsd;
            }
          } else {
            hadOfflineFailure = true;
            const errMsg =
              replayRes.error ??
              `Offline fixture replay failed for ${bp.id}. Re-capture with \`${WEBRAIL} snapshot ${bp.domain} ${bp.intent}\`.`;
            offlineFailures.push({
              id,
              error: errMsg,
            });
            actionStatus = "failed";
            actionError = errMsg;
          }
        }
        fixtureStatus = hadOfflineFailure ? "failed" : "replayed";
      }
    }

    if (
      opts?.liveProbe &&
      opts.runner &&
      bp.actionKind === "read" &&
      liveProbed < maxLive
    ) {
      liveProbed++;
      const res = await opts.runner.run(
        bp.domain,
        bp.intent,
        { limit: 2 },
        { allowBrowserFallback: false, autoHeal: false, noCache: true, cwd: lockProjectDir },
      );
      if (!res.ok) {
        const errMsg = res.error ?? "live probe failed";
        liveFailures.push({ id, error: errMsg });
        actionStatus = "failed";
        actionError = errMsg;
      }
    }

    actions.push({
      id,
      status: actionStatus,
      lockedVersion: locked.version,
      actualVersion: bp.version,
      fixtureCount,
      fixtureReplayed,
      fixtureStatus,
      ...(fixtureReplayed > 0
        ? {
            savedTokens: savedTokensTotal,
            savedUsd: Number(savedUsdTotal.toFixed(4)),
          }
        : {}),
      ...(actionError ? { error: actionError } : {}),
    });
  }

  if (opts?.offlineReplay && offlineReplayed === 0 && offlineFailures.length === 0) {
    offlineFailures.push({
      id: "*",
      error: `No offline VCR fixtures found in ${resolvedFixturesDir}. Run \`${WEBRAIL} snapshot <domain> <intent>\` first.`,
    });
  }

  const elapsedMs = Math.max(1, Math.round(performance.now() - startedAt));

  return {
    ok:
      missing.length === 0 &&
      drifted.length === 0 &&
      downgraded.length === 0 &&
      liveFailures.length === 0 &&
      offlineFailures.length === 0,
    checked: entries.length,
    missing,
    drifted,
    downgraded,
    liveFailures,
    ...(opts?.liveProbe ? { liveProbed } : {}),
    ...(opts?.offlineReplay ? { offlineReplayed, offlineSkipped, offlineFailures } : {}),
    elapsedMs,
    actions,
  };
}
