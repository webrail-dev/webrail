import crypto from "node:crypto";
import path from "node:path";
import { sanitizeBlueprint, scrubAddress, scrubBlueprintPaymentPci, type Blueprint, type InputParam } from "../schema/blueprint.js";
import type { LocalBlindVault } from "../vault/local-vault.js";

/**
 * The number of an app or of a customer in an address looks like a key, and nobody can tell from it whether it is one. So
 * it never stands in a saved action. But whoever taught the action on this computer was on that very page, and has no
 * reason to be asked for it again. It is kept here, encrypted, for exactly this action and this site.
 */
type Parts = Record<string, string>;
interface Keeper {
  vault: LocalBlindVault;
  registryDir: string;
}
const PREFIX = "webrail-address.";
const refOf = (registryDir: string, id: string) => `${PREFIX}${crypto.createHash("sha256").update(`${path.resolve(registryDir)}\0${id}`).digest("hex").slice(0, 32)}`;
const NOT_SAVED = "Part of the address of the page. It is not saved, so it has to be given.";
const KEPT_HERE = "Part of the address of the page. It is kept on this computer, so leave it out here. Another computer has to be given it.";

const hostOf = (address: string): string | null => /^https?:\/\/([^/?#:@{}]+)(?::\d+)?(?:[/?#]|$)/i.exec(address)?.[1]?.toLowerCase() ?? null;
/** An address in pieces: the parts of its path, and what is asked for behind the question mark. */
function piecesOf(address: string): { path: string[]; asks: Array<[name: string, value: string]> } {
  const [before = "", query = ""] = address.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, "").split("#")[0]!.split(/\?(.*)/s);
  return { path: before.split("/"), asks: query.split("&").filter(Boolean).map((pair) => [pair.split("=")[0]!, pair.split("=").slice(1).join("=")]) };
}
const plain = (part: string): string => {
  try {
    return decodeURIComponent(part.replace(/\+/g, " "));
  } catch {
    return "";
  }
};
const slotIn = (part: string): string | undefined => /^\{\{\s*(\w+)\s*\}\}$/.exec(part)?.[1];
const slotsIn = (text: string): string[] => [...text.matchAll(/\{\{\s*(?:json:)?(\w+)\s*\}\}/g)].map((found) => found[1]!);
/** The whole pieces of an address that stand for something. */
const wholeSlots = (address: string): string[] => {
  const { path, asks } = piecesOf(address);
  return [...path, ...asks.map(([, value]) => value)].flatMap((piece) => slotIn(piece) ?? []);
};
interface Request {
  urlTemplate: string;
  queryParams?: Record<string, string> | undefined;
}
/** With all that is asked for behind the question mark, whichever way it is kept. */
const addressOf = ({ urlTemplate, queryParams }: Request): string => {
  const more = Object.entries(queryParams ?? {}).map(([name, value]) => `${encodeURIComponent(name)}=${value}`);
  return more.length > 0 ? `${urlTemplate}${urlTemplate.includes("?") ? "&" : "?"}${more.join("&")}` : urlTemplate;
};
/** The pages and requests that an action opens by itself. */
const templatesOf = (bp: Blueprint): string[] => [...(bp.tier1_http ? [...(bp.tier1_http.preFlight ?? []).map(addressOf), addressOf(bp.tier1_http)] : []), ...(bp.tier2_dom?.steps ?? []).flatMap((step) => (step.action === "goto" ? [step.urlTemplate] : []))];
/** All that the action does, without the words about it. */
const doneBy = (bp: Blueprint) => ({ ...bp, inputs: undefined, description: undefined, telemetry: undefined, updatedAt: undefined, version: undefined });

/** The hosts whose addresses have this input as a whole piece. Null when it stands anywhere else as well: then it could be sent or typed there. */
function hostsFor(bp: Blueprint, name: string): Set<string> | null {
  const hosts = new Set<string>();
  const named = new RegExp(`\\{\\{[^{}]*\\b${name}\\b[^{}]*\\}\\}`, "g");
  let isElsewhere = false;
  const look = (node: unknown): void => {
    if (typeof node === "string") {
      const times = node.match(named)?.length ?? 0;
      if (times === 0) return;
      const host = hostOf(node);
      if (host && wholeSlots(node).filter((slot) => slot === name).length === times) hosts.add(host);
      else isElsewhere = true;
    } else if (Array.isArray(node)) node.forEach(look);
    else if (node && typeof node === "object") {
      const { queryParams, ...rest } = node as Partial<Request>;
      const isRequest = typeof rest.urlTemplate === "string" && queryParams !== undefined;
      for (const [key, value] of Object.entries(isRequest ? { ...rest, urlTemplate: addressOf(node as Request) } : node)) look(key), look(value);
    }
  };
  look(doneBy(bp));
  return isElsewhere ? null : hosts;
}

/** What stood in the address where the saved one has an input. Empty when the rest is not the same page. */
export function partsTakenOut(template: string, actual: string): Parts {
  const [saved, was] = [piecesOf(template), piecesOf(actual)];
  if (hostOf(template) !== hostOf(actual) || saved.path.length !== was.path.length) return {};
  const out: Parts = {};
  let isSame = true;
  const take = (slot: string, value: string) => {
    if (!value || (out[slot] !== undefined && out[slot] !== value)) isSame = false;
    out[slot] = value;
  };
  for (const [i, part] of saved.path.entries()) {
    const slot = slotIn(part);
    if (slot) take(slot, plain(was.path[i]!));
    else if (part !== was.path[i] && !part.includes("{{")) return {};
  }
  for (const [name, value] of saved.asks) {
    const slot = slotIn(value);
    const there = slot ? was.asks.filter(([asked]) => asked === name) : [];
    if (slot && there.length === 1) take(slot, plain(there[0]![1]));
  }
  return isSame ? out : {};
}

/** The numbers in an address that would be taken out of it when it is saved, by the names that they get then. */
export const numbersIn = (address: string): Parts => partsTakenOut(scrubAddress(address), address);

const isKept = (input: InputParam | undefined): boolean => input?.required === false && input.description === KEPT_HERE;

/**
 * What has to have a value before anything is opened: every part of a path, everything that no input was ever declared
 * for, and what is kept. Without a value it would go out as nothing, and /c//notes can be the page of everybody. Only
 * what the action finds by itself on its way is left out.
 */
function namesIn(bp: Blueprint): string[] {
  const { preFlight = [], pagination, nextPage } = bp.tier1_http ?? {};
  // What a page on the way gives, and where a list goes on, which the run finds by itself. The first page has none.
  const found = new Set([...(preFlight ?? []).flatMap((step) => step.extract.map((one) => one.asParam)), ...(pagination ? [pagination.paramName] : []), ...(nextPage?.from === "json_cursor" ? [nextPage.param] : [])]);
  const names = templatesOf(bp).flatMap((template) => {
    const inPath = new Set(piecesOf(template).path.flatMap(slotsIn));
    return slotsIn(template).filter((name) => inPath.has(name) || !bp.inputs[name] || isKept(bp.inputs[name]));
  });
  return [...new Set(names)].filter((name) => !found.has(name) && bp.inputs[name]?.default === undefined);
}

/** Declares what stands in an address without an input, so that whoever runs the action is told that it is needed. */
export function withAddressInputs(bp: Blueprint): Blueprint {
  const open = namesIn(bp).filter((name) => !bp.inputs[name]);
  if (open.length === 0) return bp;
  return { ...bp, inputs: { ...bp.inputs, ...Object.fromEntries(open.map((name) => [name, { type: "string", required: true, description: NOT_SAVED } as InputParam])) } };
}

/** As it will stand in the file. An address that went through a URL has its inputs written as %7B%7Bname%7D%7D until then. */
export const asSaved = (made: Blueprint): Blueprint => withAddressInputs(sanitizeBlueprint(scrubBlueprintPaymentPci(made)));

/** It was taken out because it looks like a key, and nobody gave it a name as something to be asked for. */
const isTakenOut = (input: InputParam | undefined): boolean => Boolean(input?.required && input.default === undefined && (input.description === NOT_SAVED || /^Runtime credential\/token parameter/.test(input.description ?? "")));

/** Keeps what was taken out of the address, and says in the action that it need not be given on this computer. */
export function keepAddress(made: Blueprint, actual: readonly string[], { vault, registryDir }: Keeper, alsoTaken: readonly string[] = []): Blueprint {
  const bp = asSaved(made);
  const parts: Parts = {};
  const from = new Set<string>();
  const hosts = new Set<string>();
  for (const template of templatesOf(bp)) {
    for (const address of actual) {
      for (const [name, value] of Object.entries(partsTakenOut(template, address))) {
        const own = hostsFor(bp, name);
        if (!(isTakenOut(bp.inputs[name]) || (alsoTaken.includes(name) && bp.inputs[name]?.default === undefined)) || own?.size !== 1 || !own.has(hostOf(address)!)) continue;
        parts[name] ??= value;
        hosts.add(hostOf(address)!);
        from.add(template);
      }
    }
  }
  const names = Object.keys(parts);
  if (names.length === 0) return bp;
  try {
    vault.set(refOf(registryDir, bp.id), JSON.stringify({ from: [...from], parts }), { allowedHosts: [...hosts] });
  } catch {
    // Without a place to keep it, it is asked for as before.
    return bp;
  }
  const inputs = { ...bp.inputs };
  for (const name of names) inputs[name] = { ...inputs[name]!, required: false, description: KEPT_HERE };
  return { ...bp, inputs };
}

/**
 * What has to be known for the address and was not given: filled in where it is kept, and named where it is not. Given
 * and empty is a slip and is never filled in, or something meant for one customer would go to another.
 */
export function fillAddress(bp: Blueprint, params: Record<string, unknown>, keeper: Keeper | null): { params: Parts; missing: string[] } {
  const open = namesIn(bp).filter((name) => params[name] === undefined || String(params[name]).trim() === "");
  const fillable = open.filter((name) => params[name] === undefined && isKept(bp.inputs[name]));
  const known = keeper && fillable.length > 0 ? keptFor(bp, keeper) : {};
  const kept = Object.fromEntries(fillable.flatMap((name) => (known[name] === undefined ? [] : [[name, known[name]]])));
  return { params: kept, missing: open.filter((name) => kept[name] === undefined) };
}

/** What is kept for this action, as far as it may still be used for it. */
function keptFor(bp: Blueprint, { vault, registryDir }: Keeper): Parts {
  try {
    const names = namesIn(bp).filter((name) => isKept(bp.inputs[name]));
    const ref = refOf(registryDir, bp.id);
    const allowed = names.length > 0 ? vault.getAllowedHosts(ref) : [];
    if (allowed.length === 0) return {};
    const { from, parts } = JSON.parse(vault.get(ref) ?? "{}") as { from?: string[]; parts?: Parts };
    // The action can have been changed since, or have learned a request. It still has to begin at the address this was
    // taken from, and what is kept goes to that site and nowhere else.
    if (!from?.length || !from.every((template) => templatesOf(bp).includes(template))) return {};
    return Object.fromEntries(
      names.flatMap((name) => {
        const hosts = hostsFor(bp, name);
        const value = parts?.[name];
        return typeof value === "string" && hosts && hosts.size > 0 && [...hosts].every((host) => allowed.includes(host)) ? [[name, value]] : [];
      }),
    );
  } catch {
    return {};
  }
}

/**
 * What a reading has to be asked with to show the page that a change was made on. By itself it would look at the page that
 * it was taught on. Null when that is another page and nobody can tell which part of its address is which.
 */
export function sameAddress(change: Blueprint, page: string | undefined, reading: Blueprint, asked: Record<string, unknown>, keeper: Keeper): Parts | null {
  const silent = fillAddress(reading, asked, keeper).params;
  if (Object.keys(silent).length === 0) return {};
  const begin = change.tier2_dom?.steps[0];
  if (begin?.action !== "goto" || !page) return null;
  // Without any number in its address there is one page, and it is the one that both were taught on.
  if (slotsIn(begin.urlTemplate).length === 0) return begin.urlTemplate === page ? {} : null;
  const now = partsTakenOut(begin.urlTemplate, page);
  const taught = keptFor(change, keeper);
  if (Object.keys(now).length === 0 || Object.keys(taught).length === 0) return null;
  if (Object.entries(now).every(([name, value]) => taught[name] === value)) return {};
  const out: Parts = {};
  for (const [name, value] of Object.entries(silent)) {
    const same = Object.keys(taught).filter((one) => taught[one] === value);
    // It has nothing to do with what is another one now.
    if (same.length === 0) return null;
    const next = now[same[0]!];
    if (next === undefined || same.some((one) => now[one] !== next)) return null;
    out[name] = next;
  }
  return out;
}

/** What is kept for this action now. Calling the result brings exactly that back, when the action itself is brought back. */
export function addressBefore(vault: LocalBlindVault, { registryDir, id }: { registryDir: string; id: string }): () => void {
  const ref = refOf(registryDir, id);
  const read = () => {
    try {
      const allowedHosts = vault.getAllowedHosts(ref);
      return allowedHosts.length > 0 ? { allowedHosts, value: vault.get(ref) } : null;
    } catch {
      return null;
    }
  };
  const before = read();
  return () => {
    try {
      if (before?.value) vault.set(ref, before.value, { allowedHosts: before.allowedHosts });
      else if (vault.getAllowedHosts(ref).length > 0) vault.delete(ref);
    } catch {
      // It is asked for then.
    }
  };
}

/** Takes away what is kept for one action, or for all of them. */
export function forgetAddress(vault: LocalBlindVault, of?: { registryDir: string; id: string }): number {
  try {
    const refs = of ? [refOf(of.registryDir, of.id)] : vault.list().flatMap(({ ref }) => (ref.startsWith(PREFIX) ? [ref] : []));
    return refs.filter((ref) => vault.delete(ref)).length;
  } catch {
    return 0;
  }
}
