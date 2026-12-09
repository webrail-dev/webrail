import fs from "node:fs";
import path from "node:path";
import type { ParamsMap } from "../engine/extractor.js";
import type { RunOptions, RunResult } from "../engine/runner.js";

const COMMON_TLDS = new Set([
  "com",
  "org",
  "net",
  "io",
  "ai",
  "dev",
  "co",
  "app",
  "gov",
  "edu",
  "gg",
  "sh",
  "to",
  "tt",
  "cc",
  "me",
  "tv",
  "xyz",
  "tech",
  "cloud",
  "store",
  "shop",
  "site",
  "space",
  "so",
  "is",
  "uk",
  "de",
  "fr",
  "ca",
  "jp",
  "br",
  "au",
]);

/**
 * Converts a domain like "github.com" or "news.ycombinator.com" into a valid
 * camelCase JS/TS identifier ("github", "newsYcombinator").
 */
export function domainToNamespace(domain: string): string {
  const clean = domain
    .toLowerCase()
    .replace(/^www\./, "")
    .trim();
  const labels = clean.split(".").filter(Boolean);
  // Strip trailing TLD (and second-level country TLD like .co.uk) when > 1 label
  while (labels.length > 1 && COMMON_TLDS.has(labels[labels.length - 1]!)) {
    labels.pop();
    if (labels.length === 1) break;
    // Only strip a second TLD if the previous was a 2-letter ccTLD paired with co/com/org
    if (!["co", "com", "org", "gov", "ac"].includes(labels[labels.length - 1]!)) {
      break;
    }
  }
  const raw = labels.join("-");
  const camel = raw
    .replace(/[^a-z0-9]+([a-z0-9])/gi, (_, ch: string) => ch.toUpperCase())
    .replace(/[^a-zA-Z0-9]/g, "");
  if (!camel) return "site";
  return /^[0-9]/.test(camel) ? `_${camel}` : camel;
}

/**
 * Converts snake_case intent ("get_commit") into camelCase method name ("getCommit").
 */
export function intentToMethod(intent: string): string {
  const camel = intent
    .trim()
    .replace(/[_-]+([a-zA-Z0-9])/g, (_, ch: string) => ch.toUpperCase())
    .replace(/[^a-zA-Z0-9]/g, "");
  if (!camel) return "run";
  return /^[0-9]/.test(camel) ? `_${camel}` : camel;
}

/**
 * Converts camelCase method name ("getCommit") back into snake_case intent ("get_commit").
 */
export function methodToIntent(method: string): string {
  return method
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/-/g, "_")
    .toLowerCase();
}

export type RunnableClientLike =
  | {
      run(
        domain: string,
        intent: string,
        params?: ParamsMap,
        opts?: RunOptions,
      ): Promise<RunResult>;
    }
  | {
      runner: {
        run(
          domain: string,
          intent: string,
          params?: ParamsMap,
          opts?: RunOptions,
        ): Promise<RunResult>;
      };
    };

function loadLockfileDomainMap(cwd = process.cwd()): Record<string, string> {
  const map: Record<string, string> = {};
  const lockPath = path.resolve(cwd, "webrail.lock");
  if (!fs.existsSync(lockPath)) return map;
  try {
    const raw = JSON.parse(fs.readFileSync(lockPath, "utf-8")) as {
      actions?: Record<string, unknown>;
    };
    for (const id of Object.keys(raw.actions ?? {})) {
      const slash = id.indexOf("/");
      if (slash > 0) {
        const domain = id.slice(0, slash);
        map[domainToNamespace(domain)] = domain;
      }
    }
  } catch {
    // ignore malformed lockfile
  }
  return map;
}

/**
 * Creates a zero-dependency typed proxy client (`rail.github.getCommit({ owner, repo, sha })`)
 * backed by any WebRailRunner or createWebRail() instance and typed via `.webrail/generated.d.ts`.
 */
export function createTypedClient<
  T = Record<string, Record<string, (params?: ParamsMap, opts?: RunOptions) => Promise<RunResult>>>,
>(
  runnerOrClient: RunnableClientLike,
  explicitDomainMap?: Record<string, string>,
): T {
  const domainMap: Record<string, string> = {
    ...loadLockfileDomainMap(),
  };
  const intentLookup = new Map<string, string>();

  const maybeReg = (
    runnerOrClient as unknown as {
      registry?: { list?: () => Array<{ domain: string; intent: string }> };
    }
  ).registry;
  if (maybeReg && typeof maybeReg.list === "function") {
    try {
      for (const bp of maybeReg.list()) {
        const ns = domainToNamespace(bp.domain);
        if (!domainMap[ns]) domainMap[ns] = bp.domain;
        intentLookup.set(`${bp.domain}:${intentToMethod(bp.intent)}`, bp.intent);
      }
    } catch {
      // ignore
    }
  }
  if (explicitDomainMap) {
    for (const [k, v] of Object.entries(explicitDomainMap)) {
      domainMap[k] = v;
    }
  }

  const execRun = (
    domain: string,
    intent: string,
    params?: ParamsMap,
    opts?: RunOptions,
  ): Promise<RunResult> => {
    if ("run" in runnerOrClient && typeof runnerOrClient.run === "function") {
      return runnerOrClient.run(domain, intent, params, opts);
    }
    if ("runner" in runnerOrClient && typeof runnerOrClient.runner.run === "function") {
      return runnerOrClient.runner.run(domain, intent, params, opts);
    }
    throw new Error("createTypedClient requires a WebRailRunner or createWebRail() instance.");
  };

  return new Proxy(
    {},
    {
      get(_target, nsProp) {
        if (typeof nsProp !== "string" || nsProp === "then" || nsProp === "toJSON") {
          return undefined;
        }
        const resolvedDomain = domainMap[nsProp] ?? `${nsProp}.com`;
        return new Proxy(
          {},
          {
            get(_nsTarget, methodProp) {
              if (typeof methodProp !== "string" || methodProp === "then") {
                return undefined;
              }
              const intent =
                intentLookup.get(`${resolvedDomain}:${methodProp}`) ??
                methodToIntent(methodProp);
              return (params: ParamsMap = {}, opts?: RunOptions) =>
                execRun(resolvedDomain, intent, params, opts);
            },
          },
        );
      },
    },
  ) as T;
}
