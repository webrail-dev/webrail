/**
 * Data that frameworks write into their pages in a form of their own. Everything here is read as text and JSON,
 * never run.
 */

export interface PageData {
  name: string;
  data: unknown;
}

const MAX_VALUES = 60_000;
const MAX_DEPTH = 24;
/** Records share parts, a brand or an author. Written out, that makes a page some times longer, never thousands of times. */
const MAX_GROWTH = 50;
const MAX_WRITTEN = 8_000_000;
type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);
const parse = (text: string): unknown => {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
};
const isUnsafe = (key: string) => key === "__proto__" || key === "constructor" || key === "prototype";

/**
 * One long list in which every entry says at which places its parts stand: `[{"name":1},"Lamp"]`. Nuxt writes the
 * names of a record as they are; React Router writes them as a place too (`{"_1":2}`).
 */
export function unflatten(values: unknown): unknown {
  if (!Array.isArray(values) || values.length < 2 || values.length > MAX_VALUES) return undefined;
  const done = new Map<number, unknown>();
  const open = new Set<number>();
  let steps = 0;
  // Few entries that name each other several times stand for more than any memory holds. Whoever reads the result goes
  // through all of it, so what counts is how long it is with every part written out.
  const written = new Map<number, number>();
  const most = Math.min(MAX_WRITTEN, 20_000 + MAX_GROWTH * values.reduce((sum: number, value) => sum + lengthOf(value), 0));
  let isTooLong = false;
  let length = 0;
  const at = (place: unknown, depth: number): unknown => {
    length += 4;
    if (typeof place !== "number" || !Number.isInteger(place) || place < 0 || place >= values.length || isTooLong) return null;
    if (done.has(place)) {
      length += written.get(place)!;
      isTooLong ||= length > most;
      return isTooLong ? null : done.get(place);
    }
    // A record that contains itself says nothing more the second time.
    if (open.has(place) || depth > MAX_DEPTH || ++steps > MAX_VALUES) return null;
    open.add(place);
    const value: unknown = values[place];
    const before = length;
    length += lengthOf(value);
    let made: unknown = value;
    if (Array.isArray(value)) {
      const [kind, part] = value as unknown[];
      if (typeof kind === "string") {
        // "Date", "Ref", "ShallowReactive" and the like stand around the value itself.
        if (/^(?:Date|D|URL|U|BigInt|B|RegExp|Symbol)$/.test(kind)) made = typeof part === "number" && kind.length > 1 ? at(part, depth + 1) : isPlain(part) ? part : null;
        else if (kind === "Set") made = value.slice(1).map((p) => at(p, depth + 1));
        else if (kind === "Map" || kind === "null") {
          const record: Json = {};
          for (const [k, v] of pairs(value.slice(1))) {
            const key = at(k, depth + 1);
            // A key is a word or a number. A record as a key would have to be written out to be one.
            if ((typeof key === "string" || typeof key === "number") && !isUnsafe(String(key))) record[String(key)] = at(v, depth + 1);
          }
          made = record;
        } else made = at(part, depth + 1);
      } else made = value.map((p) => at(p, depth + 1));
    } else if (isObject(value)) {
      const record: Json = {};
      for (const [key, place] of Object.entries(value)) {
        const named = /^_\d+$/.test(key) ? values[Number(key.slice(1))] : key;
        if (typeof named !== "string" || isUnsafe(named)) continue;
        if (named !== key) length += named.length;
        record[named] = at(place, depth + 1);
      }
      made = record;
    }
    open.delete(place);
    done.set(place, made);
    written.set(place, length - before);
    isTooLong ||= length > most;
    return made;
  };
  const root = at(0, 0);
  return typeof root === "object" && !isTooLong ? (root ?? undefined) : undefined;
}
/** How long an entry is by itself, without what stands at the places it names. */
const lengthOf = (value: unknown): number => (typeof value === "string" ? value.length + 2 : isObject(value) ? Object.keys(value).reduce((sum, key) => sum + key.length + 4, 2) : Array.isArray(value) ? value.reduce((sum: number, part) => sum + (typeof part === "string" ? part.length + 3 : 2), 2) : 5);
const isPlain = (value: unknown) => typeof value !== "object";
const pairs = (list: unknown[]): Array<[unknown, unknown]> => Array.from({ length: list.length >> 1 }, (_, i) => [list[i * 2], list[i * 2 + 1]]);

/** The text between the quotes that open at `from`, as JSON writes it. */
function quoted(text: string, from: number): { value: string; end: number } | null {
  const quote = text[from];
  if (quote !== '"' && quote !== "'") return null;
  for (let i = from + 1; i < text.length; i++) {
    if (text[i] === "\\") i++;
    else if (text[i] === quote) {
      const inside = text.slice(from + 1, i);
      const value = parse(`"${quote === "'" ? inside.replace(/\\'/g, "'").replace(/(^|[^\\])"/g, '$1\\"') : inside}"`);
      return typeof value === "string" ? { value, end: i + 1 } : null;
    }
  }
  return null;
}

/** Each text that the script hands to a function, in order: `self.__next_f.push([1,"..."])`. */
function handedOver(script: string, call: string): string[] {
  const found: string[] = [];
  for (let at = script.indexOf(call); at >= 0 && found.length < 2_000; at = script.indexOf(call, at + call.length)) {
    const start = script.slice(at + call.length, at + call.length + 12).search(/["']/);
    const text = start < 0 ? null : quoted(script, at + call.length + start);
    if (text) found.push(text.value);
  }
  return found;
}

/**
 * What the new Next.js sends: lines of `id:JSON`, spread over many calls, with the data deep inside descriptions of
 * the page. Only the lists of records matter, each under the name it bears there.
 */
function flightLists(stream: string): Record<string, unknown[]> {
  const lists: Record<string, unknown[]> = {};
  let steps = 0;
  const look = (node: unknown, name: string, depth: number): void => {
    if (depth > 40 || typeof node !== "object" || node === null || ++steps > MAX_VALUES) return;
    if (Array.isArray(node)) {
      const isList = node.length >= 3 && node.slice(0, 5).every((n) => isObject(n) && Object.keys(n).length >= 2);
      // The same list can stand there twice, once shortened.
      if (isList && name && !isUnsafe(name) && node.length > (lists[name]?.length ?? 0)) lists[name] = node;
      for (const part of node.slice(0, isList ? 2 : 2_000)) look(part, name, depth + 1);
      return;
    }
    for (const [key, part] of Object.entries(node)) look(part, key === "children" || key === "props" ? name : key, depth + 1);
  };
  for (const line of stream.split("\n")) {
    const start = /^[0-9a-f]{1,6}:(?=[[{])/i.exec(line);
    if (start && line.length < 1_500_000) look(parse(line.slice(start[0].length)), "", 0);
  }
  return lists;
}

/** Entities that a store keeps by their key (`{"Product:1":{...}}`), as the lists they came from. */
export function listsByKind(data: unknown): Record<string, unknown[]> | undefined {
  if (!isObject(data)) return undefined;
  const lists: Record<string, unknown[]> = {};
  for (const [key, value] of Object.entries(data)) {
    const kind = isObject(value) && typeof value.__typename === "string" ? value.__typename : undefined;
    if (kind && key.startsWith(`${kind}:`) && !isUnsafe(kind)) (lists[kind] ??= []).push(value);
  }
  const long = Object.entries(lists).filter(([, list]) => list.length >= 3);
  return long.length > 0 ? Object.fromEntries(long) : undefined;
}

export interface ScriptText {
  text: string;
  type: string;
  id: string;
  /** Attributes that say what SvelteKit had fetched. */
  fetchedFrom?: string;
}

/** Everything of this sort in the scripts of a page. Names stay the same from visit to visit. */
export function readFrameworkData(scripts: ScriptText[]): PageData[] {
  const found: PageData[] = [];
  const add = (name: string, data: unknown) => {
    if (typeof data === "object" && data !== null && found.length < 12) found.push({ name, data });
  };
  let flight = "";
  const stream: string[] = [];
  for (const { text, type, id, fetchedFrom } of scripts) {
    if (id === "__NUXT_DATA__" || (type === "application/json" && /^\s*\[\s*(?:\{|\[")/.test(text) && id.startsWith("__NUXT"))) add("nuxt", unflatten(parse(text)));
    else if (fetchedFrom !== undefined) {
      // The answer of an address, kept as text inside the answer.
      const kept = parse(text);
      const body = isObject(kept) && typeof kept.body === "string" ? parse(kept.body) : undefined;
      let address = fetchedFrom;
      try {
        address = new URL(fetchedFrom, "https://page.invalid").pathname;
      } catch {
        // as it is
      }
      add(`sveltekit:${address.replace(/[^\w.-]+/g, ".").slice(0, 80)}`, body);
    } else if (!type || /javascript|module/.test(type)) {
      if (text.includes("__next_f.push(")) flight += handedOver(text, "__next_f.push(").join("");
      if (text.includes("streamController.enqueue(")) stream.push(...handedOver(text, "streamController.enqueue("));
      // window.STATE = JSON.parse("...")
      const wrapped = /([A-Za-z_$][\w$]{2,60})["'\]]*\s*=\s*JSON\.parse\(\s*(?:decodeURIComponent\(\s*)?(?=["'])/g;
      for (let m = wrapped.exec(text), n = 0; m && n < 6; m = wrapped.exec(text), n++) {
        const inside = quoted(text, m.index + m[0].length);
        if (!inside || inside.value.length < 150) continue;
        let value = inside.value;
        try {
          if (m[0].includes("decodeURIComponent")) value = decodeURIComponent(value);
        } catch {
          continue;
        }
        add(`parsed:${m[1]}`, parse(value));
      }
    }
  }
  if (flight) {
    const lists = flightLists(flight);
    if (Object.keys(lists).length > 0) add("next-stream", lists);
  }
  const first = stream.map((part) => unflatten(parse(part.trim().split("\n")[0]!))).find((data) => data !== undefined);
  if (first) add("router-stream", first);
  return found;
}
