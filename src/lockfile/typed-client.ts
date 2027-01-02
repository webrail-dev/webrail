import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { ParamsMap } from "../engine/extractor.js";
import type { RunOptions, RunResult } from "../engine/runner.js";
import { normalizeDomain } from "../registry/store.js";
import { loadProjectTools } from "./promoter.js";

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
 * Converts a full domain (including TLD) into a collision-free JS/TS identifier
 * (e.g., "example.com" -> "example_com", "example.org" -> "example_org").
 */
export function domainToQualifiedNamespace(domain: string): string {
  const clean = normalizeDomain(domain);
  const token = clean
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|(?<!_)_+$/g, "");
  if (!token) return "site";
  return /^[0-9]/.test(token) ? `_${token}` : token;
}

/**
 * Deterministically assigns collision-free namespaces across a set of domains:
 * - Non-colliding domains keep their clean short camelCase name (`github.com` -> `github`).
 * - Whenever 2+ distinct domains map to the same short name (`example.com` and `example.org`
 * both wanting `example`), ALL colliding domains use their TLD-qualified namespace
 * (`example_com`, `example_org`) identically across codegen, SDK snippets, and runtime proxy.
 */
export function buildDomainNamespaceMap(domains: Iterable<string>): {
  domainToNs: Map<string, string>;
  nsToDomain: Record<string, string>;
  ambiguousShortNamespaces: Map<string, string[]>;
} {
  const uniqueDomains = Array.from(
    new Set(
      Array.from(domains)
        .map((d) => normalizeDomain(d))
        .filter(Boolean),
    ),
  ).sort();

  const shortGroups = new Map<string, string[]>();
  for (const dom of uniqueDomains) {
    const shortNs = domainToNamespace(dom);
    const list = shortGroups.get(shortNs) ?? [];
    list.push(dom);
    shortGroups.set(shortNs, list);
  }

  const ambiguousShortNamespaces = new Map<string, string[]>();
  const provisional = new Map<string, string>();
  for (const dom of uniqueDomains) {
    const shortNs = domainToNamespace(dom);
    const group = shortGroups.get(shortNs)!;
    if (group.length > 1) {
      ambiguousShortNamespaces.set(shortNs, group);
      provisional.set(dom, domainToQualifiedNamespace(dom));
    } else {
      provisional.set(dom, shortNs);
    }
  }

  const finalCounts = new Map<string, string[]>();
  for (const [dom, ns] of provisional.entries()) {
    const list = finalCounts.get(ns) ?? [];
    list.push(dom);
    finalCounts.set(ns, list);
  }

  const domainToNs = new Map<string, string>();
  const nsToDomain: Record<string, string> = {};
  for (const [dom, ns] of provisional.entries()) {
    const group = finalCounts.get(ns)!;
    let finalNs = ns;
    if (group.length > 1) {
      const qualified = domainToQualifiedNamespace(dom);
      if (qualified !== ns && !finalCounts.has(qualified)) {
        finalNs = qualified;
      } else {
        const suffix = crypto.createHash("sha256").update(dom).digest("hex").slice(0, 6);
        finalNs = `${qualified}_${suffix}`;
      }
    }
    domainToNs.set(dom, finalNs);
    nsToDomain[finalNs] = dom;
  }

  return { domainToNs, nsToDomain, ambiguousShortNamespaces };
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
 * Deterministically assigns collision-free per-domain method names across a set of intents:
 * - Single non-colliding intents keep their clean camelCase method name (`search_products` -> `searchProducts`).
 * - Whenever 2+ distinct intents map to the same camelCase name (`list_items` and `list-items`
 * both wanting `listItems`), ALL colliding intents receive a deterministic hash-suffixed name
 * (`listItems_<4hex>`) identically in `.webrail/generated.d.ts`, SDK snippets, and runtime proxy,
 * while accessing the ambiguous bare name fails closed with `AMBIGUOUS_INTENT_METHOD`.
 */
export function buildIntentMethodMap(intents: Iterable<string>): {
  intentToMethodMap: Map<string, string>;
  methodToIntentMap: Record<string, string>;
  ambiguousMethods: Map<string, string[]>;
} {
  const uniqueIntents = Array.from(
    new Set(
      Array.from(intents)
        .map((s) => String(s).trim())
        .filter(Boolean),
    ),
  ).sort();

  const baseGroups = new Map<string, string[]>();
  for (const intent of uniqueIntents) {
    const base = intentToMethod(intent);
    const list = baseGroups.get(base) ?? [];
    list.push(intent);
    baseGroups.set(base, list);
  }

  const ambiguousMethods = new Map<string, string[]>();
  const provisional = new Map<string, string>();
  for (const intent of uniqueIntents) {
    const base = intentToMethod(intent);
    const group = baseGroups.get(base)!;
    if (group.length > 1) {
      ambiguousMethods.set(base, group);
      const h4 = crypto.createHash("sha256").update(intent).digest("hex").slice(0, 4);
      provisional.set(intent, `${base}_${h4}`);
    } else {
      provisional.set(intent, base);
    }
  }

  const finalGroups = new Map<string, string[]>();
  for (const [intent, method] of provisional.entries()) {
    const list = finalGroups.get(method) ?? [];
    list.push(intent);
    finalGroups.set(method, list);
  }

  const usedMethods = new Set<string>();
  for (const [method, group] of finalGroups.entries()) {
    if (group.length === 1) usedMethods.add(method);
  }

  const intentToMethodMap = new Map<string, string>();
  const methodToIntentMap: Record<string, string> = {};
  for (const [intent, method] of provisional.entries()) {
    const group = finalGroups.get(method)!;
    let finalMethod = method;
    if (group.length > 1) {
      const base = intentToMethod(intent);
      const h8 = crypto.createHash("sha256").update(intent).digest("hex").slice(0, 8);
      finalMethod = `${base}_${h8}`;
      let idx = 2;
      while (usedMethods.has(finalMethod)) {
        finalMethod = `${base}_${h8}_${idx++}`;
      }
      usedMethods.add(finalMethod);
    }
    intentToMethodMap.set(intent, finalMethod);
    methodToIntentMap[finalMethod] = intent;
  }

  return { intentToMethodMap, methodToIntentMap, ambiguousMethods };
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

type AmbiguousIntentEntry = {
  intents: string[];
  suggested: string[];
};

function loadLockfileDomainMap(cwd = process.cwd()): {
  domainMap: Record<string, string>;
  ambiguousShortNamespaces: Map<string, string[]>;
  projectDomains: Set<string>;
  projectIntentsByDomain: Map<string, Set<string>>;
  intentLookup: Map<string, string>;
  ambiguousIntentMethods: Map<string, AmbiguousIntentEntry>;
} {
  const projectDomains = new Set<string>();
  const projectIntentsByDomain = new Map<string, Set<string>>();
  const addProjectIntent = (domain: string, intent: string): void => {
    const cleanIntent = intent.trim();
    if (!domain || !cleanIntent) return;
    projectDomains.add(domain);
    const set = projectIntentsByDomain.get(domain) ?? new Set<string>();
    set.add(cleanIntent);
    projectIntentsByDomain.set(domain, set);
  };

  const lockPath = path.resolve(cwd, "webrail.lock");
  if (fs.existsSync(lockPath)) {
    try {
      const raw = JSON.parse(fs.readFileSync(lockPath, "utf-8")) as {
        actions?: Record<string, unknown>;
      };
      for (const id of Object.keys(raw.actions ?? {})) {
        const slash = id.indexOf("/");
        if (slash > 0) {
          const domain = normalizeDomain(id.slice(0, slash));
          const intent = id.slice(slash + 1);
          addProjectIntent(domain, intent);
        }
      }
    } catch {
      // ignore malformed lockfile
    }
  }
  // Also read `.webrail/tools/*.json` so promoted project tools resolve immediately in fresh checkouts
  try {
    for (const tool of loadProjectTools(cwd)) {
      const domain = normalizeDomain(tool.domain);
      addProjectIntent(domain, tool.intent);
    }
  } catch {
    // ignore
  }

  const intentLookup = new Map<string, string>();
  const ambiguousIntentMethods = new Map<string, AmbiguousIntentEntry>();
  for (const [domain, intents] of projectIntentsByDomain.entries()) {
    const builtMethods = buildIntentMethodMap(intents);
    for (const [method, intent] of Object.entries(builtMethods.methodToIntentMap)) {
      intentLookup.set(`${domain}:${method}`, intent);
    }
    for (const [baseMethod, candidates] of builtMethods.ambiguousMethods.entries()) {
      ambiguousIntentMethods.set(`${domain}:${baseMethod}`, {
        intents: candidates,
        suggested: candidates.map((c) => builtMethods.intentToMethodMap.get(c) ?? c),
      });
    }
  }

  const built = buildDomainNamespaceMap(projectDomains);
  const domainMap: Record<string, string> = { ...built.nsToDomain };
  // Also allow explicit TLD-qualified access for every project domain when not already mapped
  for (const dom of projectDomains) {
    const q = domainToQualifiedNamespace(dom);
    if (!domainMap[q]) domainMap[q] = dom;
  }
  return {
    domainMap,
    ambiguousShortNamespaces: built.ambiguousShortNamespaces,
    projectDomains,
    projectIntentsByDomain,
    intentLookup,
    ambiguousIntentMethods,
  };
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
  cwd?: string,
): T {
  const effectiveCwd =
    cwd ??
    (runnerOrClient as unknown as { projectDir?: string }).projectDir ??
    process.cwd();
  const loaded = loadLockfileDomainMap(effectiveCwd);
  const domainMap: Record<string, string> = {
    ...loaded.domainMap,
  };
  const ambiguousShortNamespaces = new Map<string, string[]>(loaded.ambiguousShortNamespaces);
  const intentLookup = new Map<string, string>(loaded.intentLookup);
  const ambiguousIntentMethods = new Map<string, AmbiguousIntentEntry>(
    loaded.ambiguousIntentMethods,
  );

  const maybeReg = (
    runnerOrClient as unknown as {
      registry?: { list?: () => Array<{ domain: string; intent: string }> };
    }
  ).registry;
  if (maybeReg && typeof maybeReg.list === "function") {
    try {
      const regOnlyDomains = new Set<string>();
      const regIntentsByDomain = new Map<string, Set<string>>();
      for (const bp of maybeReg.list()) {
        const domain = normalizeDomain(bp.domain);
        const intent = String(bp.intent ?? "").trim();
        if (!domain || !intent) continue;
        const projSet = loaded.projectIntentsByDomain.get(domain);
        if (!projSet || !projSet.has(intent)) {
          const set = regIntentsByDomain.get(domain) ?? new Set<string>();
          set.add(intent);
          regIntentsByDomain.set(domain, set);
        }
        if (!loaded.projectDomains.has(domain)) {
          regOnlyDomains.add(domain);
        }
      }
      for (const [domain, intents] of regIntentsByDomain.entries()) {
        const hasProjectIntents = (loaded.projectIntentsByDomain.get(domain)?.size ?? 0) > 0;
        const candidates = hasProjectIntents
          ? Array.from(intents).filter((intent) => {
              const base = intentToMethod(intent);
              return (
                !intentLookup.has(`${domain}:${base}`) &&
                !ambiguousIntentMethods.has(`${domain}:${base}`)
              );
            })
          : Array.from(intents);
        if (candidates.length === 0) continue;
        const regBuiltMethods = buildIntentMethodMap(candidates);
        for (const [method, intent] of Object.entries(regBuiltMethods.methodToIntentMap)) {
          const key = `${domain}:${method}`;
          if (!intentLookup.has(key) && !ambiguousIntentMethods.has(key)) {
            intentLookup.set(key, intent);
          }
        }
        for (const [baseMethod, colliding] of regBuiltMethods.ambiguousMethods.entries()) {
          const key = `${domain}:${baseMethod}`;
          if (!intentLookup.has(key) && !ambiguousIntentMethods.has(key)) {
            ambiguousIntentMethods.set(key, {
              intents: colliding,
              suggested: colliding.map((c) => regBuiltMethods.intentToMethodMap.get(c) ?? c),
            });
          }
        }
      }
      if (regOnlyDomains.size > 0) {
        const regBuilt = buildDomainNamespaceMap(regOnlyDomains);
        for (const [ns, dom] of Object.entries(regBuilt.nsToDomain)) {
          if (!domainMap[ns] && !ambiguousShortNamespaces.has(ns)) {
            domainMap[ns] = dom;
          }
        }
        for (const [shortNs, doms] of regBuilt.ambiguousShortNamespaces.entries()) {
          if (!domainMap[shortNs] && !ambiguousShortNamespaces.has(shortNs)) {
            ambiguousShortNamespaces.set(shortNs, doms);
          }
        }
        for (const dom of regOnlyDomains) {
          const q = domainToQualifiedNamespace(dom);
          if (!domainMap[q]) domainMap[q] = dom;
        }
      }
    } catch {
      // ignore
    }
  }
  if (explicitDomainMap) {
    for (const [k, v] of Object.entries(explicitDomainMap)) {
      domainMap[k] = v;
      ambiguousShortNamespaces.delete(k);
    }
  }

  const execRun = (
    domain: string,
    intent: string,
    params?: ParamsMap,
    opts?: RunOptions,
  ): Promise<RunResult> => {
    if ("run" in runnerOrClient && typeof runnerOrClient.run === "function") {
      return runnerOrClient.run(domain, intent, params, { repairsItself: true, ...opts });
    }
    if ("runner" in runnerOrClient && typeof runnerOrClient.runner.run === "function") {
      return runnerOrClient.runner.run(domain, intent, params, { repairsItself: true, ...opts });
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
        if (ambiguousShortNamespaces.has(nsProp)) {
          const candidates = ambiguousShortNamespaces.get(nsProp)!;
          throw new Error(
            `AMBIGUOUS_DOMAIN_NAMESPACE: Namespace "${nsProp}" collides across multiple domains (${candidates.join(", ")}). Use the TLD-qualified namespace instead (${candidates.map((d) => domainToQualifiedNamespace(d)).join(", ")}).`,
          );
        }
        const resolvedDomain = domainMap[nsProp] ?? `${nsProp}.com`;
        return new Proxy(
          {},
          {
            get(_nsTarget, methodProp) {
              if (typeof methodProp !== "string" || methodProp === "then") {
                return undefined;
              }
              const lookupDomain = normalizeDomain(resolvedDomain) || resolvedDomain;
              const methodKey = `${lookupDomain}:${methodProp}`;
              if (ambiguousIntentMethods.has(methodKey)) {
                const entry = ambiguousIntentMethods.get(methodKey)!;
                throw new Error(
                  `AMBIGUOUS_INTENT_METHOD: Method "${methodProp}" on "${lookupDomain}" collides across multiple intents (${entry.intents.join(", ")}). Use a disambiguated method name instead (${entry.suggested.join(", ")}).`,
                );
              }
              const intent =
                intentLookup.get(methodKey) ??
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
