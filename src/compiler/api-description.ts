/**
 * Some sites describe their own interface for programs in a file (OpenAPI, formerly Swagger). When a page names
 * that file, the address for a list can be looked up instead of guessed.
 */

type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

/** Files of this sort that the page itself points to. */
export function descriptionsNamedOn(html: string, pageUrl: string): string[] {
  const found = new Set<string>();
  const add = (address: string) => {
    if (URL.canParse(address, pageUrl)) found.add(new URL(address, pageUrl).toString());
  };
  const text = html.slice(0, 2_000_000).replace(/\\\//g, "/");
  for (const m of text.matchAll(/["'(=]([^"'()\s<>=]{0,200}(?:openapi|swagger|api-docs)(?:[^"'()\s<>=]{0,60})\.json|[^"'()\s<>=]{0,200}\/v[23]\/api-docs)["'),\s>]/gi)) add(m[1]!);
  // The usual viewer keeps the address in a small script beside it.
  for (const m of text.matchAll(/["']([^"'\s<>]{0,200}swagger-initializer\.js)["']/gi)) add(m[1]!);
  return [...found].slice(0, 4);
}

const singular = (word: string) => word.replace(/ies$/, "y").replace(/(?:ses|xes)$/, (m) => m.slice(0, -2)).replace(/([^s])s$/, "$1");
const words = (text: string) => text.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 2).map(singular);
const COMMON = new Set(["list", "get", "all", "find", "search", "show", "fetch", "read", "browse", "api", "the", "and", "for", "with", "return", "latest", "recent"]);

/** The address that gives the asked list to everybody, with the values the description itself proposes. */
export function addressFor(description: unknown, descriptionUrl: string, intent: string): string | null {
  if (!isObject(description) || !isObject(description.paths)) return null;
  const asked = new Set(words(intent).filter((w) => !COMMON.has(w)));
  if (asked.size === 0) return null;
  const server = list(description.servers).filter(isObject).map((s) => s.url).find((u) => typeof u === "string") as string | undefined;
  const old = typeof description.host === "string" ? `${list(description.schemes).includes("http") && !list(description.schemes).includes("https") ? "http" : "https"}://${description.host}${typeof description.basePath === "string" ? description.basePath : ""}` : undefined;
  const base = server ?? old ?? "/";
  if (!URL.canParse(base, descriptionUrl)) return null;
  const root = new URL(base, descriptionUrl).toString().replace(/\/$/, "");
  let best: { address: string; score: number } | null = null;
  for (const [path, methods] of Object.entries(description.paths).slice(0, 2_000)) {
    const op = isObject(methods) ? methods.get : undefined;
    if (!isObject(op) || path.includes("{") || op.deprecated === true) continue;
    // What needs a key is not for everybody.
    if (list(op.security ?? description.security).some((s) => isObject(s) && Object.keys(s).length > 0) && !list(op.security).some((s) => isObject(s) && Object.keys(s).length === 0)) continue;
    const inPath = words(path);
    const about = new Set([...inPath, ...words(`${String(op.operationId ?? "")} ${String(op.summary ?? "")} ${list(op.tags).join(" ")}`)]);
    const hits = [...asked].filter((w) => about.has(w)).length;
    if (hits === 0) continue;
    const query = new URLSearchParams();
    let isComplete = true;
    for (const p of [...list((methods as Json).parameters), ...list(op.parameters)].filter(isObject)) {
      const schema = isObject(p.schema) ? p.schema : p;
      const value = p.example ?? schema.default ?? list(schema.enum)[0] ?? (isObject(schema.items) ? (schema.items.default ?? list(schema.items.enum)[0]) : undefined);
      const isNeeded = p.required === true;
      if (p.in === "query" && typeof p.name === "string" && (isNeeded || (value !== undefined && schema.default !== undefined))) {
        if (value === undefined || typeof value === "object") isComplete = !isNeeded && isComplete;
        else query.set(p.name, String(value));
      } else if (isNeeded && p.in !== "query") isComplete = false;
    }
    if (!isComplete) continue;
    const answers = isObject(op.responses) ? JSON.stringify(op.responses["200"] ?? op.responses.default ?? {}) : "";
    const score = hits * 10 + (hits === asked.size ? 5 : 0) + (/"type":"array"/.test(answers) ? 4 : 0) + (asked.has(inPath.at(-1) ?? "") ? 3 : 0) - path.split("/").length - query.size;
    if (!best || score > best.score) best = { address: `${root}${path}${query.size > 0 ? `?${query}` : ""}`, score };
  }
  return best?.address ?? null;
}
