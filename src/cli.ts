#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { BlueprintRegistry, normalizeDomain } from "./registry/store.js";
import { WebRailRunner } from "./engine/runner.js";
import { buildSanitizedProofSampleItems, type Blueprint } from "./schema/blueprint.js";
import { closeSharedBrowser } from "./engine/dom-runner.js";
import { createWebRailMcpServer } from "./mcp/server.js";
import { createRemoteSyncHooks } from "./registry/remote-client.js";
import { resolveDefaultBlueprintsDir } from "./adapter/playwright-dropin.js";
import { LocalBlindVault } from "./vault/local-vault.js";
import {
  checkLockfile,
  formatLockCheckMarkdown,
  generateGithubActionsWorkflow,
  pinBlueprintsInProject,
  writeCodegenTypes,
  writeLockfile,
} from "./lockfile/lock-and-codegen.js";
import { createCanonicalNamespaces } from "./canonical/interfaces.js";
import {
  ensureAutoProvisionedConnection,
  getUserConfigPath,
  isOfflineEnv,
  isShareDisabledEnv,
  normalizeRegistryOrigin,
  resolveRuntimeConnection,
  saveUserConfig,
} from "./config/user-config.js";
import {
  consumeMilestoneTip,
  formatSavingsReceipt,
  loadLocalStats,
  resetLocalStats,
} from "./config/local-stats.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_BLUEPRINTS_DIR = resolveDefaultBlueprintsDir();

function mergeJsonMcpServer(configPath: string): boolean {
  try {
    let existing: Record<string, unknown> = {};
    if (fs.existsSync(configPath)) {
      const raw = fs.readFileSync(configPath, "utf-8").trim();
      if (raw) {
        const parsed = JSON.parse(raw) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          existing = parsed as Record<string, unknown>;
        }
      }
    }
    const prevServers =
      existing.mcpServers && typeof existing.mcpServers === "object" && !Array.isArray(existing.mcpServers)
        ? (existing.mcpServers as Record<string, unknown>)
        : {};
    existing.mcpServers = {
      ...prevServers,
      webrail: {
        command: "npx",
        args: ["-y", "webrail", "mcp"],
      },
    };
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify(existing, null, 2) + "\n", "utf-8");
    return true;
  } catch {
    return false;
  }
}

function tryExecQuiet(bin: string, args: string[]): boolean {
  try {
    execFileSync(bin, args, { stdio: "ignore", timeout: 8000 });
    return true;
  } catch {
    return false;
  }
}

function autoInstallMcpClients(target: string): string[] {
  const installed: string[] = [];
  const home = os.homedir();
  const wantAll = target === "all" || target === "auto";

  if (wantAll || target === "claude-code" || target === "claude") {
    if (tryExecQuiet("claude", ["mcp", "add", "webrail", "--", "npx", "-y", "webrail", "mcp"])) {
      installed.push("Claude Code (`claude mcp add webrail -- npx -y webrail mcp`)");
    }
  }

  if (wantAll || target === "codex") {
    if (tryExecQuiet("codex", ["mcp", "add", "webrail", "--", "npx", "-y", "webrail", "mcp"])) {
      installed.push("Codex (`codex mcp add webrail -- npx -y webrail mcp`)");
    }
  }

  const cursorDir = path.join(home, ".cursor");
  if ((wantAll && fs.existsSync(cursorDir)) || target === "cursor") {
    const cursorCfg = path.join(cursorDir, "mcp.json");
    if (mergeJsonMcpServer(cursorCfg)) {
      installed.push(`Cursor (${cursorCfg})`);
    }
  }

  const claudeDesktopDir =
    process.platform === "darwin"
      ? path.join(home, "Library", "Application Support", "Claude")
      : process.platform === "win32"
        ? path.join(process.env.APPDATA ?? home, "Claude")
        : path.join(home, ".config", "Claude");
  if ((wantAll && fs.existsSync(claudeDesktopDir)) || target === "claude-desktop") {
    const desktopCfg = path.join(claudeDesktopDir, "claude_desktop_config.json");
    if (mergeJsonMcpServer(desktopCfg)) {
      installed.push(`Claude Desktop (${desktopCfg})`);
    }
  }

  return installed;
}

function parseFlags(args: string[]): Record<string, string> {
  const flags: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = args[i + 1];
      if (next && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = "true";
      }
    }
  }
  return flags;
}

async function main() {
  const [, , cmd, ...rest] = process.argv;

  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log("1.1.3");
    return;
  }

  const usageText = [
    "webrail CLI v1.1.3",
    "Commands:",
    "  webrail init [claude-code|cursor|codex] [--key <apiKey>] [--email <e>] [--write]",
    "  webrail login [url] [--status]           (one-time local browser sign-in saved to ~/.webrail/chrome-profile)",
    "  webrail resume [handoffId]               (complete human verification/login in visible Chrome, then let agent continue)",
    "  webrail logout                           (wipe saved local ~/.webrail/chrome-profile cookies)",
    "  webrail discover [--domain <d>] [--query <q>] [--intent <i>] [--limit <n>]",
    "  webrail run <domain> <intent> [--query <q>] [--limit <n>] [--dry-run] [--idempotency-key <k>] [--profile] [--cdp <http://127.0.0.1:9222>] [--debug]",
    "  webrail commerce search <query> [--domains a,b] [--maxPrice 100] [--sortBy price_asc]",
    "  webrail jobs search [query] [--domains a,b] [--remote]",
    "  webrail compile <url> <intent> [--actionKind read|write] [--private] [--no-lock] [--browser] [--headless] [--profile] [--cdp <http://127.0.0.1:9222>]",
    "  webrail codegen [--domains a,b] [--lock webrail.lock] [--out .webrail/generated.d.ts]",
    "  webrail snapshot <domain> <intent> [--query <q>] [--fixtures .webrail/fixtures]",
    "  webrail init-ci [--out .github/workflows/webrail-check.yml] [--force]",
    "  webrail check [--lock webrail.lock] [--offline] [--live] [--format json|markdown]",
    "  webrail vault <set|list|delete> ...",
    "  webrail stats [--json] [--reset]",
    "  webrail dashboard [--tab usage|private|writes|team] [--no-open]",
    "  webrail whoami",
    "  webrail upgrade <pro|scale>",
    "  webrail mcp",
  ].join("\n");

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    console.log(usageText);
    return;
  }

  const registry = new BlueprintRegistry(DEFAULT_BLUEPRINTS_DIR);
  const cliOfflineFlag = rest.some(
    (a) => a === "--offline" || /^--offline=(?:1|true|yes|on)$/i.test(a),
  );
  const cliOffline = cliOfflineFlag || isOfflineEnv();
  const autoProvisionCmds = new Set(["discover", "run", "codegen"]);
  const conn =
    !cliOffline && autoProvisionCmds.has(cmd)
      ? await ensureAutoProvisionedConnection(undefined, { offline: cliOffline })
      : resolveRuntimeConnection();
  const remoteUrl = cliOffline ? undefined : conn.registryUrl;
  const apiKey = cliOffline ? undefined : conn.apiKey;
  const orgId = process.env.WEBRAIL_ORG_ID;
  const vault = new LocalBlindVault();
  const syncReadOnly = Boolean(conn.autoProvisioned) || isShareDisabledEnv();
  const syncHooks = remoteUrl
    ? createRemoteSyncHooks(remoteUrl, apiKey, orgId, { readOnly: syncReadOnly })
    : undefined;
  const runner = new WebRailRunner(registry, syncHooks, { vault });
  const canonical = createCanonicalNamespaces(registry, runner);

  try {
    if (cmd === "discover") {
      const flags = parseFlags(rest);
      const localList = registry.list({ domain: flags.domain, intent: flags.intent });
      const seen = new Map<
        string,
        {
          id: string;
          version: number;
          actionKind: string;
          tiers: string;
          avgDirectMs: number;
          description: string;
        }
      >();
      for (const bp of localList) {
        const tiers = [
          bp.tier1_http ? "T1:HTTP" : null,
          bp.tier2_dom ? "T2:DOM" : null,
        ]
          .filter(Boolean)
          .join("+");
        seen.set(bp.id, {
          id: bp.id,
          version: bp.version,
          actionKind: bp.actionKind,
          tiers: tiers || "T1:HTTP",
          avgDirectMs: bp.telemetry.avgTier1Ms,
          description: bp.description,
        });
      }
      if (syncHooks?.list) {
        const remoteList = await syncHooks
          .list({
            domain: flags.domain,
            intent: flags.intent,
            query: flags.query,
            limit: flags.limit ? Number(flags.limit) : undefined,
          })
          .catch(() => []);
        for (const r of remoteList) {
          if (!seen.has(r.id)) {
            seen.set(r.id, {
              id: r.id,
              version: r.version,
              actionKind: r.actionKind,
              tiers: r.preferredMode === "browser" ? "T2:DOM" : "T1:HTTP",
              avgDirectMs: r.avgDirectMs,
              description: r.description,
            });
          }
        }
      }
      let allItems = Array.from(seen.values()).sort((a, b) => a.id.localeCompare(b.id));
      if (flags.query) {
        const tokens = flags.query
          .toLowerCase()
          .split(/[\s/_-]+/)
          .filter(Boolean);
        allItems = allItems.filter((item) => {
          const hay = `${item.id} ${item.description}`.toLowerCase();
          return tokens.every((t) => hay.includes(t));
        });
      }
      if (flags.limit && Number.isFinite(Number(flags.limit)) && Number(flags.limit) > 0) {
        allItems = allItems.slice(0, Number(flags.limit));
      }
      const formatLine = (item: (typeof allItems)[number]) => {
        const meta = [
          `v${item.version}`,
          item.actionKind,
          item.tiers,
          ...(item.avgDirectMs > 0 ? [`avg=${item.avgDirectMs}ms`] : []),
        ].join(", ");
        return `${item.id} (${meta}) - ${item.description}`;
      };

      const isUnfiltered = !flags.domain && !flags.intent && !flags.query && !flags.limit && flags.all !== "true";
      if (isUnfiltered && process.stdout.isTTY && allItems.length > 30) {
        const uniqueDomains = new Set(allItems.map((x) => x.id.split("/")[0])).size;
        const featuredIds = [
          "github.com/get_repository",
          "github.com/get_readme",
          "github.com/list_files",
          "news.ycombinator.com/frontpage_stories",
          "news.ycombinator.com/get_comments",
          "huggingface.co/search_models",
          "stackoverflow.com/top_questions",
          "stackoverflow.com/get_answers",
          "status.openai.com/get_status",
          "anthropic.com/list_jobs",
          "openai.com/list_jobs",
          "stripe.com/list_jobs",
          "ridge.com/search_products",
          "ridge.com/add_to_cart",
          "espn.com/nba_scoreboard",
          "store.steampowered.com/featured_deals",
          "world.openfoodfacts.org/get_barcode",
          "open-meteo.com/get_forecast",
          "en.wikipedia.org/search_articles",
          "npmjs.com/search_packages",
        ];
        const byIdMap = new Map(allItems.map((i) => [i.id, i]));
        const featured = featuredIds
          .map((id) => byIdMap.get(id))
          .filter((x): x is (typeof allItems)[number] => Boolean(x));
        const sample = featured.length >= 10 ? featured : allItems.slice(0, 20);
        console.log(
          `webrail catalog: ${allItems.length.toLocaleString("en-US")} live actions across ${uniqueDomains.toLocaleString("en-US")} sites\n`,
        );
        console.log("Popular actions:");
        for (const item of sample) {
          console.log(`  ${formatLine(item)}`);
        }
        const remaining = Math.max(0, allItems.length - sample.length);
        console.log(
          `\n... and ${remaining.toLocaleString("en-US")} more actions.`,
        );
        console.log(
          "Filter with `--domain <site>` or `--intent <name>`, or pass `--all` to print every line.",
        );
        return;
      }

      for (const item of allItems) {
        console.log(formatLine(item));
      }
      return;
    }

    if (cmd === "run") {
      const [domain, intent, ...flagArgs] = rest;
      if (!domain || !intent) {
        console.error(
          "Usage: webrail run <domain> <intent> [--query '...'] [--limit 5] [--dry-run] [--idempotency-key <k>]",
        );
        process.exit(1);
      }
      const flags = parseFlags(flagArgs);
      const limit = flags.limit ? Number(flags.limit) : 5;
      const autoHeal = flags["no-heal"] !== "true";
      const debug = flags.debug === "true";
      const forceDirect = flags["force-direct"] === "true";
      const dryRun = flags["dry-run"] === "true";
      const idempotencyKey = flags["idempotency-key"];
      const cdpUrl = flags.cdp && flags.cdp !== "true" ? flags.cdp : undefined;
      const useProfile = flags.profile === "true";
      const maxWritesPerDay = flags["max-writes"] ? Number(flags["max-writes"]) : undefined;
      const result = await runner.run(domain, intent, flags, {
        limit,
        autoHeal,
        debug,
        forceDirect,
        dryRun,
        idempotencyKey,
        cdpUrl,
        useProfile,
        autoTier15OnMiss: flags["no-discover"] !== "true",
        writePolicy: maxWritesPerDay !== undefined ? { maxWritesPerDay } : undefined,
      });
      console.log(JSON.stringify(result, null, 2));
      if (result.ok && result.mode === "direct" && flags.quiet !== "true") {
        const stats = loadLocalStats();
        const runSaved = Math.max(0, (10_000 - result.latencyMs) / 1000).toFixed(1);
        const totalMin = (stats.estimatedMsSaved / 60_000).toFixed(1);
        console.error(
          `[webrail] ${result.latencyMs}ms direct (saved ~${runSaved}s vs browser | total: ${stats.directCalls} direct runs, ${totalMin}m saved · npx webrail dashboard)`,
        );
        const tip = consumeMilestoneTip({ actionKind: result.actionKind });
        if (tip) {
          console.error(`[webrail] ${tip}`);
        }
      }
      process.exitCode = result.ok ? 0 : 1;
      return;
    }

    if (cmd === "snapshot") {
      const [domain, intent, ...flagArgs] = rest;
      if (!domain || !intent) {
        console.error(
          "Usage: webrail snapshot <domain> <intent> [--query '...'] [--limit 5] [--fixtures .webrail/fixtures]",
        );
        process.exit(1);
      }
      const flags = parseFlags(flagArgs);
      const limit = flags.limit ? Number(flags.limit) : 5;
      const fixturesDir = path.resolve(flags.fixtures ?? ".webrail/fixtures");
      const snapParams: Record<string, string | number | boolean> = {};
      for (const [k, v] of Object.entries(flags)) {
        if (["limit", "fixtures", "no-lock", "lock"].includes(k)) continue;
        snapParams[k] = v;
      }
      const result = await runner.run(domain, intent, snapParams, {
        limit,
        vcrMode: "record",
        fixturesDir,
        autoHeal: false,
        noCache: true,
      });
      let pinned = false;
      if (result.ok && flags["no-lock"] !== "true") {
        const bp = registry.get(domain, intent);
        if (bp) {
          pinned = pinBlueprintsInProject([bp], registry).pinned;
        }
      }
      console.log(
        JSON.stringify(
          {
            ok: result.ok,
            blueprintId: result.blueprintId,
            fixturesDir,
            itemCount: result.items.length,
            latencyMs: result.latencyMs,
            pinnedToLockfile: pinned,
            ...(result.ok
              ? { hint: "Run `npx webrail check --offline` in CI to replay with 0 network calls (~0.7ms)." }
              : { error: result.error, recoveryHint: result.recoveryHint }),
          },
          null,
          2,
        ),
      );
      process.exitCode = result.ok ? 0 : 1;
      return;
    }

    if (cmd === "commerce") {
      const [sub, ...subArgs] = rest;
      const flags = parseFlags(subArgs);
      if (sub === "search") {
        const query = subArgs[0] && !subArgs[0].startsWith("--") ? subArgs[0] : flags.query ?? "";
        const domains = flags.domains ? flags.domains.split(",").map((s) => s.trim()) : undefined;
        const out = await canonical.commerce.search({
          query,
          domains,
          maxPrice: flags.maxPrice ? Number(flags.maxPrice) : undefined,
          budgetMs: flags.budgetMs ? Number(flags.budgetMs) : 2500,
          sortBy: flags.sortBy === "price_asc" ? "price_asc" : "relevance",
        });
        console.log(JSON.stringify(out, null, 2));
        process.exitCode = out.ok ? 0 : 1;
        return;
      }
      console.error("Usage: webrail commerce search <query> [--domains a,b] [--maxPrice 100] [--sortBy price_asc]");
      process.exit(1);
    }

    if (cmd === "jobs") {
      const [sub, ...subArgs] = rest;
      const flags = parseFlags(subArgs);
      if (sub === "search") {
        const query = subArgs[0] && !subArgs[0].startsWith("--") ? subArgs[0] : flags.query;
        const domains = flags.domains ? flags.domains.split(",").map((s) => s.trim()) : undefined;
        const out = await canonical.jobs.search({
          query,
          domains,
          remoteOnly: flags.remote === "true",
          budgetMs: flags.budgetMs ? Number(flags.budgetMs) : 2500,
        });
        console.log(JSON.stringify(out, null, 2));
        process.exitCode = out.ok ? 0 : 1;
        return;
      }
      console.error("Usage: webrail jobs search [query] [--domains a,b] [--remote]");
      process.exit(1);
    }

    if (cmd === "vault") {
      const [sub, ...vaultRest] = rest;
      const flags = parseFlags(vaultRest);
      const positional = vaultRest.filter(
        (t, idx) => !t.startsWith("--") && !(idx > 0 && vaultRest[idx - 1].startsWith("--")),
      );
      const ref = positional[0];
      const value = positional[1] ?? process.env.WEBRAIL_VAULT_VALUE;
      if (sub === "set") {
        if (!ref || !value) {
          console.error(
            "Usage: webrail vault set <ref> <secretValue> --host <domain> (or set WEBRAIL_VAULT_VALUE env)",
          );
          process.exit(1);
        }
        const allowedHosts = flags.host
          ? flags.host
              .split(",")
              .map((h) => h.trim())
              .filter(Boolean)
          : undefined;
        if (!allowedHosts || allowedHosts.length === 0) {
          console.error(
            "Error: --host <domain> is required when storing a vault secret so credentials can never be sent to unintended domains.\n" +
              "Usage: webrail vault set <ref> <secretValue> --host <domain>",
          );
          process.exit(1);
        }
        const meta = vault.set(ref, value, { allowedHosts });
        console.log(
          JSON.stringify(
            { ok: true, stored: meta, ...(allowedHosts ? { allowedHosts } : {}) },
            null,
            2,
          ),
        );
        return;
      }
      if (sub === "list") {
        console.log(JSON.stringify({ ok: true, entries: vault.list() }, null, 2));
        return;
      }
      if (sub === "delete") {
        if (!ref) {
          console.error("Usage: webrail vault delete <ref>");
          process.exit(1);
        }
        console.log(JSON.stringify({ ok: true, deleted: vault.delete(ref) }, null, 2));
        return;
      }
      console.error("Usage: webrail vault <set|list|delete> ...");
      process.exit(1);
    }

    if (cmd === "stats") {
      const flags = parseFlags(rest);
      if (flags.reset === "true") {
        resetLocalStats();
        console.log(JSON.stringify({ ok: true, reset: true }, null, 2));
        return;
      }
      const stats = loadLocalStats();
      if (flags.json === "true") {
        console.log(
          JSON.stringify(
            {
              ok: true,
              ...stats,
              uniqueSites: stats.uniqueDomainHashes.length,
            },
            null,
            2,
          ),
        );
        return;
      }
      console.log(formatSavingsReceipt(stats));
      return;
    }

    if (cmd === "codegen") {
      const flags = parseFlags(rest);
      const lockPath = path.resolve(flags.lock ?? "webrail.lock");
      const outPath = path.resolve(flags.out ?? ".webrail/generated.d.ts");
      const domainList = flags.domains
        ? flags.domains
            .split(",")
            .map((d) => normalizeDomain(d))
            .filter(Boolean)
        : flags.domain
          ? [normalizeDomain(flags.domain)]
          : [];
      const domainSet = new Set(domainList);
      const byId = new Map<string, Blueprint>();

      for (const bp of registry.list({ intent: flags.intent })) {
        if (domainSet.size === 0 || domainSet.has(normalizeDomain(bp.domain))) {
          byId.set(bp.id, bp);
        }
      }

      if (
        syncHooks?.list &&
        syncHooks?.pull &&
        (domainSet.size > 0 || Boolean(flags.intent) || flags.remote === "true")
      ) {
        const remoteList = await syncHooks
          .list({
            domain: domainList.length === 1 ? domainList[0] : undefined,
            intent: flags.intent,
          })
          .catch(() => []);
        const candidates = remoteList
          .filter(
            (r) =>
              !byId.has(r.id) &&
              (domainSet.size === 0 || domainSet.has(normalizeDomain(r.domain))),
          )
          .slice(0, 50);

        const pullFn = syncHooks.pull;
        for (let i = 0; i < candidates.length; i += 10) {
          const batch = candidates.slice(i, i + 10);
          const pulled = await Promise.all(
            batch.map((c) => pullFn(c.domain, c.intent).catch(() => null)),
          );
          for (const bp of pulled) {
            if (bp) {
              byId.set(bp.id, bp);
              try {
                registry.save(bp);
              } catch {
                // ignore read-only cache dir
              }
            }
          }
        }
      }

      const bps = Array.from(byId.values());
      const lock = writeLockfile(lockPath, bps);
      const types = writeCodegenTypes(outPath, bps);
      console.log(
        JSON.stringify(
          {
            ok: true,
            lockfile: lockPath,
            typesFile: types.outPath,
            actionsLocked: Object.keys(lock.actions).length,
          },
          null,
          2,
        ),
      );
      return;
    }

    if (cmd === "init-ci") {
      const flags = parseFlags(rest);
      const outPath = path.resolve(flags.out ?? ".github/workflows/webrail-check.yml");
      if (fs.existsSync(outPath) && flags.force !== "true") {
        console.log(
          JSON.stringify(
            {
              ok: true,
              skipped: true,
              workflowPath: outPath,
              hint: "Workflow already exists. Pass --force to overwrite.",
            },
            null,
            2,
          ),
        );
        return;
      }
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, generateGithubActionsWorkflow(), "utf-8");
      console.log(
        JSON.stringify(
          {
            ok: true,
            workflowPath: outPath,
            hint: "Commit webrail.lock, .webrail/fixtures/, and this workflow to run 0-network contract checks on every PR.",
          },
          null,
          2,
        ),
      );
      return;
    }

    if (cmd === "check") {
      const flags = parseFlags(rest);
      const lockPath = path.resolve(flags.lock ?? "webrail.lock");
      const isOfflineCheck = cliOfflineFlag;
      const res = await checkLockfile(lockPath, registry, {
        liveProbe: flags.live === "true",
        offlineReplay: isOfflineCheck,
        fixturesDir: flags.fixtures ? path.resolve(flags.fixtures) : undefined,
        runner,
        syncHooks: isOfflineCheck ? undefined : syncHooks,
      });
      if (flags.format === "markdown" || flags.format === "md") {
        process.stdout.write(formatLockCheckMarkdown(res));
      } else {
        console.log(JSON.stringify(res, null, 2));
      }
      process.exitCode = res.ok ? 0 : 1;
      return;
    }

    if (cmd === "compile" || cmd === "record") {
      const [url, intent, ...flagArgs] = rest;
      if (!url || !intent) {
        console.error(
          "Usage: webrail compile <url> <intent> [--actionKind read|write] [--private] [--timeout 120000]",
        );
        process.exit(1);
      }
      const flags = parseFlags(flagArgs);
      const { recordInteractiveSession, scrubBlueprintForPublicShare } = await import(
        "./compiler/recorder.js"
      );
      const isHeadless = flags.headless === "true";
      const cdpUrl = flags.cdp && flags.cdp !== "true" ? flags.cdp : undefined;
      const useProfile = !cdpUrl && flags.profile === "true";
      // Tier 1.5 browserless HTTP auto-discovery runs FIRST by default for read actions
      // unless the user explicitly requested --browser, --cdp, --profile, or interactive write recording.
      const httpFirst =
        flags["http-first"] === "true" ||
        (flags.browser !== "true" && !cdpUrl && !useProfile && flags.actionKind !== "write");
      console.error(
        cdpUrl
          ? `Attaching to local Chrome via CDP (${cdpUrl}) at ${url} to compile "${intent}"...`
          : useProfile
            ? `Using local saved profile (~/.webrail/chrome-profile) headlessly at ${url} to compile "${intent}"...`
            : httpFirst
              ? `Running Tier 1.5 browserless HTTP discovery on ${url} for "${intent}" (escalating to Tier 2 only if needed)...`
              : isHeadless
                ? `Capturing ${url} headlessly to compile "${intent}"...`
                : `Opening Chromium at ${url}. Perform "${intent}" once, then close the tab to compile your zero-eval blueprint...`,
      );
      const recorded = await recordInteractiveSession({
        url,
        intent,
        actionKind: flags.actionKind === "write" ? "write" : flags.actionKind === "read" ? "read" : undefined,
        visibility: flags.private === "true" || useProfile ? "private" : undefined,
        headless: useProfile ? (flags.browser === "true" ? false : true) : isHeadless,
        httpFirst,
        cdpUrl,
        useProfile,
        timeoutMs: flags.timeout ? Number(flags.timeout) : isHeadless || useProfile ? 2000 : 120_000,
      });
      if (recorded.ok && recorded.blueprint) {
        const saved = registry.save(recorded.blueprint);
        // Private/authenticated/internal schemas auto-sync strictly to the caller's org-isolated Private Vault;
        // anonymous public schemas help improve webrail (scrubbed defaults, zero PII/cookies).
        let sharedAnonymously = false;
        let syncedToPrivateVault = false;
        let privateSyncHint: string | undefined;
        if (saved.visibility === "private") {
          if (syncHooks?.pushPrivate && !isShareDisabledEnv() && !conn.autoProvisioned) {
            syncedToPrivateVault = await syncHooks.pushPrivate(saved).catch(() => false);
            if (!syncedToPrivateVault) {
              privateSyncHint =
                "Could not sync to cloud Private Schemas. Check your API key or run `npx -y webrail init`.";
            }
          } else {
            privateSyncHint =
              "Saved locally only. Run `npx -y webrail init` first to sync private schemas to your org dashboard.";
          }
        } else if (
          saved.visibility === "public" &&
          recorded.verifiedDirect &&
          syncHooks?.push &&
          !isShareDisabledEnv() &&
          !conn.autoProvisioned &&
          flags["no-share"] !== "true"
        ) {
          sharedAnonymously = await syncHooks
            .push(scrubBlueprintForPublicShare(saved), buildSanitizedProofSampleItems(saved))
            .catch(() => false);
        }
        const pinRes =
          flags["no-lock"] === "true"
            ? { pinned: false, totalLocked: 0 }
            : pinBlueprintsInProject([saved], registry);
        console.log(
          JSON.stringify(
            {
              ok: true,
              blueprintId: saved.id,
              actionKind: saved.actionKind,
              visibility: saved.visibility,
              tierUsed: recorded.tierUsed,
              responseType: recorded.responseTypeUsed,
              chainStepCount: recorded.chainStepCount,
              preFlightDetected: recorded.preFlightDetected,
              twoQueryDiffUsed: recorded.twoQueryDiffUsed,
              verifiedDirect: recorded.verifiedDirect,
              ...(recorded.authRequiredForDirect ? { authRequiredForDirect: true } : {}),
              ...(recorded.vaultSetupHint ? { vaultSetupHint: recorded.vaultSetupHint } : {}),
              syncedToPrivateVault,
              ...(privateSyncHint ? { privateSyncHint } : {}),
              sharedAnonymously,
              pinnedToLockfile: pinRes.pinned,
              ...(pinRes.pinned
                ? { lockfile: pinRes.lockPath, typesFile: pinRes.typesPath }
                : {}),
              summary: recorded.summary,
              sampleItems: recorded.sampleItems.slice(0, 3),
            },
            null,
            2,
          ),
        );
        if (syncedToPrivateVault) {
          console.error(
            "[webrail] Synced to your org-isolated Private Schemas -> inspect at: npx webrail dashboard --tab private",
          );
        } else if (recorded.vaultSetupHint) {
          console.error(`[webrail] Next step for 0-browser direct replay: ${recorded.vaultSetupHint}`);
        }
      } else {
        if (recorded.axSnapshot) {
          console.error(
            `Compact AX-Tree snapshot (${recorded.axSnapshot.nodeCount} nodes, ~${recorded.axSnapshot.estimatedTokens} tokens):\n${recorded.axSnapshot.compactText}`,
          );
        }
        console.error(recorded.summary);
        process.exitCode = 1;
      }
      return;
    }

    if (cmd === "learn") {
      const [url, intent, ...flagArgs] = rest;
      if (!url || !intent) {
        console.error(
          "Usage: webrail learn <url> <intent> [--queryParam query] [--sample '...']",
        );
        process.exit(1);
      }
      const learnerSpec = "./compiler/learner.js";
      const mod = (await import(learnerSpec).catch(() => null)) as
        | { learnFromUrl?: (o: Record<string, unknown>) => Promise<{ ok: boolean; blueprint?: import("./schema/blueprint.js").Blueprint; tier1Verified: boolean; summary: string; items: unknown[] }> }
        | null;
      if (!mod?.learnFromUrl) {
        const flags = parseFlags(flagArgs);
        const { recordInteractiveSession } = await import("./compiler/recorder.js");
        const compiled = await recordInteractiveSession({
          url,
          intent,
          visibility: flags.private === "true" ? "private" : undefined,
          headless: true,
          timeoutMs: flags.timeout ? Number(flags.timeout) : 1500,
        });
        if (compiled.ok && compiled.blueprint) {
          const saved = registry.save(compiled.blueprint);
          console.log(
            JSON.stringify(
              {
                ok: true,
                blueprintId: saved.id,
                visibility: saved.visibility,
                tier1Verified: compiled.verifiedDirect,
                summary: compiled.summary,
                sampleItems: compiled.sampleItems.slice(0, 3),
              },
              null,
              2,
            ),
          );
        } else {
          console.error(compiled.summary);
          process.exitCode = 1;
        }
        return;
      }
      const flags = parseFlags(flagArgs);
      const learned = await mod.learnFromUrl({
        url,
        intent,
        queryParamName: flags.queryParam,
        querySampleValue: flags.sample,
      });
      if (learned.ok && learned.blueprint) {
        const saved = registry.save(learned.blueprint);
        console.log(
          JSON.stringify(
            {
              ok: true,
              blueprintId: saved.id,
              tier1Verified: learned.tier1Verified,
              summary: learned.summary,
              sampleItems: learned.items.slice(0, 3),
            },
            null,
            2,
          ),
        );
      } else {
        console.error(learned.summary);
        process.exitCode = 1;
      }
      return;
    }

    if (cmd === "mcp") {
      const server = createWebRailMcpServer(DEFAULT_BLUEPRINTS_DIR, {
        disableRemoteSync: cliOffline,
      });
      const transport = new StdioServerTransport();
      await server.connect(transport);
      return;
    }

    if (cmd === "registry") {
      const serverSpec = "./server/registry-server.js";
      const mod = (await import(serverSpec).catch(() => null)) as
        | { createRegistryServer?: (o: Record<string, unknown>) => { start: () => Promise<{ url: string }>; stop: () => Promise<void>; storage: { kind: string; list: (f: Record<string, unknown>) => Promise<unknown[]> } } }
        | null;
      if (!mod?.createRegistryServer) {
        console.error(
          "Hosted registry server module is not included in the thin client package.",
        );
        process.exit(1);
      }
      const flags = parseFlags(rest);
      const port = Number(flags.port ?? process.env.PORT ?? 8787);
      const host =
        flags.host ??
        process.env.HOST ??
        (process.env.PORT || process.env.NODE_ENV === "production"
          ? "0.0.0.0"
          : "127.0.0.1");
      const quorum = Number(flags.quorum ?? process.env.QUORUM ?? 1);
      const databaseUrl = flags.databaseUrl ?? process.env.DATABASE_URL;
      const requireAuth =
        flags["require-auth"] === "true" ||
        process.env.REQUIRE_AUTH === "true" ||
        process.env.REQUIRE_AUTH === "1";
      const enableCanary =
        flags.canary === "true" ||
        process.env.ENABLE_CANARY === "true" ||
        process.env.ENABLE_CANARY === "1";
      const enableDriftWorker =
        flags["drift-worker"] === "true" ||
        process.env.ENABLE_DRIFT_WORKER === "true" ||
        process.env.ENABLE_DRIFT_WORKER === "1";

      const stripeSecretKey = process.env.STRIPE_SECRET_KEY?.trim();
      const srv = mod.createRegistryServer({
        registryDir: DEFAULT_BLUEPRINTS_DIR,
        databaseUrl,
        host,
        port,
        quorumThreshold: quorum,
        requireAuth,
        enableServerCanaryVerify: enableCanary,
        enableDriftWorker,
        allowedOrigins: process.env.ALLOWED_ORIGINS?.trim() || "*",
        stripeWebhookSecret: process.env.STRIPE_WEBHOOK_SECRET?.trim(),
        stripeCheckout: stripeSecretKey
          ? {
              secretKey: stripeSecretKey,
              pricePro: process.env.STRIPE_PRICE_PRO?.trim(),
              priceScale: process.env.STRIPE_PRICE_SCALE?.trim(),
              successUrl: process.env.STRIPE_SUCCESS_URL?.trim(),
              cancelUrl: process.env.STRIPE_CANCEL_URL?.trim(),
            }
          : undefined,
      });

      const started = await srv.start();
      const count = (await srv.storage.list({ visibility: "public" })).length;
      console.log(
        `webrail shared registry listening at ${started.url} (storage=${srv.storage.kind}, ${count} blueprints, quorum=${quorum}, auth=${requireAuth}, driftWorker=${enableDriftWorker})`,
      );

      let shuttingDown = false;
      const shutdown = async (sig: string) => {
        if (shuttingDown) return;
        shuttingDown = true;
        console.log(`Received ${sig}, draining webrail registry server...`);
        try {
          await srv.stop();
        } finally {
          process.exit(0);
        }
      };
      process.once("SIGTERM", () => void shutdown("SIGTERM"));
      process.once("SIGINT", () => void shutdown("SIGINT"));
      return;
    }

    if (cmd === "init") {
      const flags = parseFlags(rest);
      const explicitTarget =
        (rest[0] && !rest[0].startsWith("--") ? rest[0].toLowerCase() : undefined) ??
        (flags.target && flags.target !== "true" ? flags.target.toLowerCase() : undefined);
      const target = explicitTarget ?? "auto";
      const targetRegistry =
        cliOffline || flags.offline === "true"
          ? undefined
          : (flags.registry ?? remoteUrl ?? "https://api.webrail.dev").replace(/\/+$/, "");
      const targetOrigin = normalizeRegistryOrigin(targetRegistry);
      const savedOrigin = normalizeRegistryOrigin(conn.config.registryUrl);
      const existingOriginKey = targetOrigin
        ? conn.config.keysByOrigin?.[targetOrigin]
        : undefined;
      let activeKey =
        existingOriginKey?.apiKey ??
        (targetOrigin && savedOrigin && targetOrigin === savedOrigin ? apiKey : undefined);
      let activePrefix =
        existingOriginKey?.keyPrefix ??
        (targetOrigin && savedOrigin && targetOrigin === savedOrigin
          ? conn.config.keyPrefix
          : undefined);
      let activeTier =
        existingOriginKey?.tier ??
        (targetOrigin && savedOrigin && targetOrigin === savedOrigin
          ? conn.config.tier ?? "free"
          : "free");
      let activeLimit: number | undefined;
      let provisioned = false;
      let linkedExistingKey = false;
      let upgradedAutoProvisioned = false;
      let onlineProvisionFailed = false;

      if (targetRegistry) {
        if (flags.key) {
          const providedKey = flags.key.trim();
          let verifyErr: unknown = null;
          let verified = false;
          for (let attempt = 1; attempt <= 2; attempt++) {
            try {
              const resp = await fetch(`${targetRegistry}/v1/keys/me`, {
                headers: { "x-webrail-key": providedKey },
                redirect: "error",
                signal: AbortSignal.timeout(10_000),
              });
              const data = (await resp.json()) as {
                ok?: boolean;
                keyPrefix?: string;
                tier?: "free" | "pro" | "scale";
                monthlyLimit?: number;
                error?: string;
              };
              if (resp.ok && data.ok) {
                activeKey = providedKey;
                activePrefix = data.keyPrefix ?? providedKey.slice(0, 14);
                activeTier = data.tier ?? "free";
                activeLimit = data.monthlyLimit;
                linkedExistingKey = true;
                verified = true;
                saveUserConfig({
                  registryUrl: targetRegistry,
                  apiKey: activeKey,
                  keyPrefix: activePrefix,
                  tier: activeTier,
                  email: flags.email,
                });
                verifyErr = null;
                break;
              }
              console.error(
                `Error: could not verify API key against ${targetRegistry}: ${data.error ?? `HTTP ${resp.status}`}`,
              );
              process.exit(1);
            } catch (err) {
              verifyErr = err;
              if (attempt < 2) {
                await new Promise((r) => setTimeout(r, 600));
              }
            }
          }
          if (!verified && verifyErr) {
            console.error(
              `Error: could not reach ${targetRegistry}: ${verifyErr instanceof Error ? verifyErr.message : String(verifyErr)}`,
            );
            process.exit(1);
          }
        } else if (!activeKey || flags.force === "true") {
          let lastErr: unknown = null;
          for (let attempt = 1; attempt <= 2; attempt++) {
            try {
              const resp = await fetch(`${targetRegistry}/v1/keys/signup`, {
                method: "POST",
                headers: { "content-type": "application/json" },
                redirect: "error",
                body: JSON.stringify({
                  label: flags.label ?? `${target}-cli`,
                  email: flags.email,
                }),
                signal: AbortSignal.timeout(10_000),
              });
              const data = (await resp.json()) as {
                ok?: boolean;
                apiKey?: string;
                keyPrefix?: string;
                tier?: "free" | "pro" | "scale";
                error?: string;
              };
              if (resp.ok && data.ok && data.apiKey) {
                activeKey = data.apiKey;
                activePrefix = data.keyPrefix;
                activeTier = data.tier ?? "free";
                provisioned = true;
                saveUserConfig({
                  registryUrl: targetRegistry,
                  apiKey: activeKey,
                  keyPrefix: activePrefix,
                  tier: activeTier,
                  email: flags.email,
                });
                lastErr = null;
                break;
              } else {
                onlineProvisionFailed = true;
                console.error(
                  `Error: could not provision free key from ${targetRegistry}: ${data.error ?? `HTTP ${resp.status}`}`,
                );
                lastErr = null;
                break;
              }
            } catch (err) {
              lastErr = err;
              if (attempt < 2) {
                await new Promise((r) => setTimeout(r, 600));
              }
            }
          }
          if (lastErr) {
            onlineProvisionFailed = true;
            console.error(
              `Error: could not reach ${targetRegistry}: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`,
            );
          }
          if (onlineProvisionFailed) {
            console.error(
              `Offline starter mode remains usable locally (${registry.list().length} starter action(s)). Retry online setup with: npx -y webrail init${flags.registry ? ` --registry ${flags.registry}` : ""}`,
            );
            process.exit(1);
          }
        } else {
          const wasAutoProvisioned =
            existingOriginKey?.autoProvisioned === true ||
            (Boolean(targetOrigin) &&
              Boolean(savedOrigin) &&
              targetOrigin === savedOrigin &&
              conn.config.autoProvisioned === true);
          if (wasAutoProvisioned && activeKey) {
            upgradedAutoProvisioned = true;
            saveUserConfig({
              registryUrl: targetRegistry,
              apiKey: activeKey,
              keyPrefix: activePrefix,
              tier: activeTier,
              autoProvisioned: false,
              ...(flags.email ? { email: flags.email } : {}),
            });
          } else {
            saveUserConfig({ registryUrl: targetRegistry });
          }
        }
      }

      let projectPinnedCount = 0;
      if (flags.write === "true") {
        const bps = registry.list();
        writeLockfile(path.resolve("webrail.lock"), bps);
        writeCodegenTypes(path.resolve(".webrail/generated.d.ts"), bps);
        projectPinnedCount = bps.length;
      } else if (
        flags["no-lock"] !== "true" &&
        process.env.VITEST !== "true" &&
        fs.existsSync(path.resolve("package.json"))
      ) {
        const localBps = registry.list().slice(0, 20);
        const pinned = pinBlueprintsInProject(localBps, registry);
        if (pinned.pinned) projectPinnedCount = pinned.totalLocked;
      }

      const snippet = {
        mcpServers: {
          webrail: {
            command: "npx",
            args: ["-y", "webrail", "mcp"],
          },
        },
      };
      if (linkedExistingKey) {
        const limitText = activeLimit ? `, ${activeLimit.toLocaleString("en-US")} calls/mo` : "";
        console.log(
          `Connected ${activeTier.toUpperCase()} API key (${activePrefix}...${limitText}) and saved to ${getUserConfigPath()}`,
        );
      } else if (provisioned) {
        console.log(
          `Provisioned ${activeTier} API key (${activePrefix}...) and saved to ${getUserConfigPath()}`,
        );
      } else if (upgradedAutoProvisioned && targetRegistry) {
        console.log(
          `Enabled cloud sync for saved webrail config (${activePrefix ?? "key configured"}, registry=${targetRegistry})`,
        );
      } else if (activeKey && targetRegistry) {
        console.log(
          `Using saved webrail config (${activePrefix ?? "key configured"}, registry=${targetRegistry})`,
        );
      }

      const skipAutoInstall =
        target === "none" ||
        flags["no-install"] === "true" ||
        process.env.VITEST === "true" ||
        Boolean(process.env.WEBRAIL_CONFIG_PATH);
      const installedClients = skipAutoInstall ? [] : autoInstallMcpClients(target);

      if (installedClients.length > 0) {
        console.log("");
        console.log("Automatically connected webrail MCP to:");
        for (const c of installedClients) {
          console.log(`  [ok] ${c}`);
        }
        console.log("");
        console.log('Ready! Open your agent (e.g. Claude Code / Cursor / Codex) and try asking:');
        console.log('  "Compare 10-inch frying pans on HexClad and Misen, add the cheapest in-stock one to cart, and give me the checkout link"');
        console.log('  "Check the live service status of OpenAI, Anthropic, Stripe, and GitHub right now"');
        console.log('  "Get the latest release and top 3 open issues on anthropics/claude-code on GitHub"');
      } else {
        console.log(`# One-command setup for your MCP client:`);
        console.log("#   Claude Code : claude mcp add webrail -- npx -y webrail mcp");
        console.log("#   Codex       : codex mcp add webrail -- npx -y webrail mcp");
        console.log("#   Cursor      : npx -y webrail init cursor");
        console.log("#   Remote MCP  : https://api.webrail.dev/mcp (ChatGPT / remote MCP hosts)");
        console.log(
          `# Or add this JSON manually to your ${explicitTarget && explicitTarget !== "none" ? explicitTarget : "MCP client"} config:`,
        );
        console.log(JSON.stringify(snippet, null, 2));
      }
      if (projectPinnedCount > 0) {
        console.log(
          `Pinned ${projectPinnedCount} action contract(s) to webrail.lock + .webrail/generated.d.ts (disable with --no-lock).`,
        );
      }
      console.log("");
      console.log("# Quick CLI commands:");
      console.log('#   1) Run a live action  : npx webrail run github.com get_repository --owner anthropics --repo claude-code');
      console.log("#   2) Pin schemas & TS   : npx webrail codegen --domains github.com,ridge.com,anthropic.com");
      console.log("#   3) Offline CI fixture : npx webrail snapshot github.com trending_repositories && npx webrail check --offline");
      console.log("#   4) Compile a new site : npx webrail compile <url> <intent> [--private]");
      console.log("#   5) Open account UI    : npx webrail dashboard");
      return;
    }

    if (cmd === "login") {
      const flags = parseFlags(rest);
      const {
        getDefaultChromeProfileDir,
        hasSavedChromeProfile,
        launchPersistentProfilePage,
      } = await import("./engine/cdp-fallback.js");
      const { assertSafePublicUrl } = await import("./engine/net-guard.js");
      const profileDir = getDefaultChromeProfileDir();
      if (flags.status === "true") {
        console.log(
          JSON.stringify(
            {
              ok: true,
              loggedInProfileExists: hasSavedChromeProfile(profileDir),
              profileDir,
              hint: "Run `npx webrail login [url]` to sign in locally, or `npx webrail logout` to wipe saved cookies.",
            },
            null,
            2,
          ),
        );
        return;
      }
      if ((process.env.CI === "true" || process.env.CI === "1") && flags.force !== "true") {
        console.error(
          "Refused to open an interactive browser window in CI (CI=true/1). Use Blind Local Vault (`webrail vault set`) for headless backend/CI credentials.",
        );
        process.exit(1);
      }
      const startUrl = rest.find((t) => !t.startsWith("--"));
      if (startUrl) {
        const allowLocal =
          process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
        await assertSafePublicUrl(startUrl, { allowLocalhost: allowLocal });
      }
      console.error(
        `Opening local webrail browser profile (${profileDir}, mode 0700, no debug port).\n` +
          `Sign into the sites you want your local agent to access, then close the browser window.\n` +
          `Cookies stay strictly on your machine and are reused headlessly by webrail_act / webrail_learn.`,
      );
      const conn = await launchPersistentProfilePage({ headless: false, profileDir });
      let onSigInt: (() => void) | undefined;
      let closed = false;
      const waitForClose = new Promise<void>((resolve) => {
        const finish = () => {
          if (closed) return;
          closed = true;
          resolve();
        };
        conn.context.once("close", finish);
        onSigInt = finish;
        process.on("SIGINT", finish);
      });
      try {
        if (startUrl) {
          await conn.page.goto(startUrl, { waitUntil: "domcontentloaded", timeout: 30_000 }).catch(() => {});
        }
        if (!closed) {
          await waitForClose;
        }
      } finally {
        if (onSigInt) process.off("SIGINT", onSigInt);
        await conn.release();
      }
      console.log(
        JSON.stringify(
          {
            ok: true,
            profileDir,
            saved: hasSavedChromeProfile(profileDir),
            nextStep:
              "Your local MCP/CLI agents now reuse this session headlessly (0 popups, private schemas only). Wipe anytime with: npx webrail logout",
          },
          null,
          2,
        ),
      );
      return;
    }

    if (cmd === "resume") {
      const flags = parseFlags(rest);
      const {
        getDefaultChromeProfileDir,
        hasSavedChromeProfile,
        installPageSsrfGuards,
        launchPersistentProfilePage,
      } = await import("./engine/cdp-fallback.js");
      const {
        loadHumanHandoff,
        loadLatestPendingHandoff,
        markHumanHandoffResolved,
        redactUrlForLog,
      } = await import("./engine/handoff-store.js");
      if ((process.env.CI === "true" || process.env.CI === "1") && flags.force !== "true") {
        console.error(
          "Refused to open an interactive verification browser in CI (CI=true/1).",
        );
        process.exit(1);
      }
      const allowLocal =
        process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
      const explicitId = rest.find((t) => !t.startsWith("--"));
      const handoff = explicitId
        ? await loadHumanHandoff(explicitId, { allowLocalhost: allowLocal })
        : await loadLatestPendingHandoff({ allowLocalhost: allowLocal });
      if (!handoff) {
        console.error(
          explicitId
            ? `Handoff "${explicitId}" not found or expired.`
            : "No pending human verification or login handoff found. Run `npx webrail login [url]` to sign in manually.",
        );
        process.exit(1);
      }
      const displayUrl = redactUrlForLog(handoff.url);
      let displayHost = "";
      try {
        displayHost = new URL(handoff.url).hostname;
      } catch {
        displayHost = "(unknown host)";
      }
      const profileDir = getDefaultChromeProfileDir();
      console.error(
        `Opening local webrail browser (${profileDir}, mode 0700, no debug port) for human ${handoff.kind}:\n` +
          `  Host  : ${displayHost} (verify this is the site you expect before signing in)\n` +
          `  URL   : ${displayUrl}\n` +
          `  Reason: ${handoff.reason}\n` +
          `Complete the check/login in the browser window, then close the window to save cookies locally and let your agent resume.`,
      );
      const conn = await launchPersistentProfilePage({ headless: false, profileDir });
      let onSigInt: (() => void) | undefined;
      let closed = false;
      let ssrfBlockReason: string | null = null;
      let gotoFailed = false;
      let gotoError: string | undefined;
      const ssrfGuard = await installPageSsrfGuards(conn.page, {
        allowLocalhost: allowLocal,
        isolatedContext: true,
        allowSafePopups: true,
        onNavigationBlock: (reason) => {
          if (!ssrfBlockReason) ssrfBlockReason = reason;
        },
      });
      // Register close/SIGINT listener BEFORE goto so closing mid-navigation never hangs the CLI
      const waitForClose = new Promise<void>((resolve) => {
        const finish = () => {
          if (closed) return;
          closed = true;
          resolve();
        };
        conn.context.once("close", finish);
        onSigInt = finish;
        process.on("SIGINT", finish);
      });
      try {
        try {
          await conn.page.goto(handoff.url, { waitUntil: "domcontentloaded", timeout: 30_000 });
        } catch (err) {
          if (!closed) {
            gotoFailed = true;
            gotoError = err instanceof Error ? err.message : String(err);
          }
        }
        if (!ssrfBlockReason && !gotoFailed && !closed) {
          await waitForClose;
        }
      } finally {
        ssrfGuard.dispose();
        if (onSigInt) process.off("SIGINT", onSigInt);
        await conn.release();
      }
      if (ssrfBlockReason || gotoFailed) {
        console.log(
          JSON.stringify(
            {
              ok: false,
              errorCode: ssrfBlockReason ? "SSRF_BLOCKED" : "NAVIGATION_FAILED",
              error: ssrfBlockReason ?? gotoError ?? "Failed to open handoff URL",
              handoffId: handoff.id,
              url: displayUrl,
              resolved: false,
            },
            null,
            2,
          ),
        );
        process.exit(1);
      }
      const resolved = markHumanHandoffResolved(handoff.id);
      console.log(
        JSON.stringify(
          {
            ok: resolved,
            handoffId: handoff.id,
            url: displayUrl,
            profileDir,
            saved: hasSavedChromeProfile(profileDir),
            resolved,
            nextStep:
              "Verification saved locally in ~/.webrail/chrome-profile. Tell your agent to retry — webrail_act / webrail_learn will now reuse this session headlessly.",
          },
          null,
          2,
        ),
      );
      return;
    }

    if (cmd === "logout") {
      const { wipeSavedChromeProfile } = await import("./engine/cdp-fallback.js");
      const res = wipeSavedChromeProfile();
      console.log(
        JSON.stringify(
          {
            ok: true,
            wiped: res.wiped,
            profileDir: res.profileDir,
            message: res.wiped
              ? "Removed saved local webrail browser profile and cookies."
              : "No saved local webrail browser profile found.",
          },
          null,
          2,
        ),
      );
      return;
    }

    if (cmd === "dashboard") {
      const flags = parseFlags(rest);
      if (!remoteUrl || !apiKey) {
        console.error(
          "No webrail API key configured. Run `npx webrail init` first.",
        );
        process.exit(1);
      }
      const allowedTabs = new Set(["usage", "private", "writes", "team"]);
      const tab = flags.tab && allowedTabs.has(flags.tab) ? flags.tab : undefined;
      const webBase = (
        flags.url ??
        process.env.WEBRAIL_DASHBOARD_URL ??
        "https://webrail.dev"
      ).replace(/\/+$/, "");
      const resp = await fetch(
        `${remoteUrl.replace(/\/+$/, "")}/v1/auth/dashboard-ticket`,
        {
          method: "POST",
          headers: { "x-webrail-key": apiKey },
          redirect: "error",
          signal: AbortSignal.timeout(10_000),
        },
      );
      const data = (await resp.json().catch(() => ({}))) as {
        ok?: boolean;
        ticket?: string;
        expiresInSec?: number;
        error?: string;
      };
      if (!resp.ok || !data.ok || !data.ticket) {
        console.error(
          data.error ?? `Could not create dashboard login ticket (HTTP ${resp.status})`,
        );
        process.exit(1);
      }
      const hashParts = [`dashboard-ticket=${encodeURIComponent(data.ticket)}`];
      if (tab) hashParts.push(`tab=${encodeURIComponent(tab)}`);
      const dashUrl = `${webBase}/account.html#${hashParts.join("&")}`;
      const skipOpen = flags["no-open"] === "true" || process.env.VITEST === "true";
      let opened = false;
      if (!skipOpen) {
        try {
          if (process.platform === "darwin") {
            const child = spawn("open", [dashUrl], { detached: true, stdio: "ignore" });
            child.unref();
            opened = true;
          } else if (process.platform === "win32") {
            const child = spawn("cmd", ["/c", "start", "", dashUrl], {
              detached: true,
              stdio: "ignore",
            });
            child.unref();
            opened = true;
          } else {
            const child = spawn("xdg-open", [dashUrl], {
              detached: true,
              stdio: "ignore",
            });
            child.unref();
            opened = true;
          }
        } catch {
          opened = false;
        }
      }
      if (opened) {
        console.log(
          `Opened webrail dashboard (${tab ?? "usage"} tab) in your browser using a single-use ${data.expiresInSec ?? 60}s login ticket.`,
        );
      } else {
        console.log(
          `Open your webrail dashboard (single-use link, valid ${data.expiresInSec ?? 60}s):\n${dashUrl}`,
        );
      }
      return;
    }

    if (cmd === "whoami") {
      if (!remoteUrl || !apiKey) {
        console.log(
          JSON.stringify(
            {
              ok: false,
              configured: false,
              configPath: getUserConfigPath(),
              hint: "Run `npx webrail init` to provision a free API key.",
            },
            null,
            2,
          ),
        );
        return;
      }
      const resp = await fetch(`${remoteUrl.replace(/\/+$/, "")}/v1/keys/me`, {
        headers: { "x-webrail-key": apiKey },
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
      });
      const data = (await resp.json()) as Record<string, unknown>;
      const localStats = loadLocalStats();
      if (localStats.totalCalls > 0) {
        data.localStats = {
          totalCalls: localStats.totalCalls,
          directCalls: localStats.directCalls,
          uniqueSites: localStats.uniqueDomainHashes.length,
          estimatedMsSaved: localStats.estimatedMsSaved,
          estimatedUsdSaved: localStats.estimatedUsdSaved,
        };
      }
      console.log(JSON.stringify(data, null, 2));
      process.exitCode = resp.ok ? 0 : 1;
      return;
    }

    if (cmd === "upgrade") {
      const tier = rest[0] === "scale" ? "scale" : "pro";
      if (!remoteUrl || !apiKey) {
        console.error(
          "No webrail API key configured. Run `npx webrail init` first.",
        );
        process.exit(1);
      }
      const resp = await fetch(
        `${remoteUrl.replace(/\/+$/, "")}/v1/billing/checkout`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-webrail-key": apiKey,
          },
          redirect: "error",
          signal: AbortSignal.timeout(10_000),
          body: JSON.stringify({ tier }),
        },
      );
      const data = (await resp.json()) as { ok?: boolean; url?: string; error?: string };
      if (!resp.ok || !data.url) {
        console.error(data.error ?? `Checkout failed (HTTP ${resp.status})`);
        process.exit(1);
      }
      console.log(`Open Stripe Checkout to upgrade to ${tier.toUpperCase()}:\n${data.url}`);
      return;
    }

    if (cmd === "studio") {
      const studioSpec = "./studio/server.js";
      const mod = (await import(studioSpec).catch(() => null)) as
        | { createStudioServer?: (dir: string, port: number) => { start: () => Promise<{ url: string }> } }
        | null;
      if (!mod?.createStudioServer) {
        console.error(
          "Studio UI is not included in the thin client package.",
        );
        process.exit(1);
      }
      const flags = parseFlags(rest);
      const port = flags.port ? Number(flags.port) : 8788;
      const studio = mod.createStudioServer(DEFAULT_BLUEPRINTS_DIR, port);
      const started = await studio.start();
      console.log(`webrail studio running locally at ${started.url}`);
      return;
    }

    console.error(`Unknown command: ${cmd}\n`);
    console.error(usageText);
    process.exitCode = 1;
  } finally {
    if (cmd !== "mcp" && cmd !== "registry" && cmd !== "studio") {
      await closeSharedBrowser();
    }
  }
}

main().catch((err) => {
  const showStack =
    process.argv.includes("--debug") || process.env.WEBRAIL_DEBUG === "1";
  if (showStack) {
    console.error(err);
  } else {
    console.error(err instanceof Error ? `Error: ${err.message}` : `Error: ${String(err)}`);
  }
  process.exit(1);
});
