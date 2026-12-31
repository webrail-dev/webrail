import { isSensitiveSecretValue } from "../engine/public-fetch.js";
import { isStateChangingGetUrl } from "../engine/safety-policy.js";
import { routesOf, takesKey, tellRoutes, valuesIn, valuesOfAnswer, type RouteRun } from "./as-route.js";
import { asStranger, type Ask } from "./as-stranger.js";
import { asHeard, flat, type Heard, type SavedCode } from "./saved-code.js";

/**
 * Whether a page is public. Somebody can be signed in in more ways than anybody could list: a stored state, a header, a
 * form that the program fills in, a key. So nobody asks how. The addresses that gave the result are asked once more by a
 * stranger who brings nothing. Only when the stranger is given the same is it public, and when that cannot be shown,
 * nothing of it leaves this computer.
 */
const MOST_ASKED = 3;
const MOST_VALUES = 40;
/** Of a page itself a little is another one each time: a clock, a counter, what is new. */
const MOST_OF_A_PAGE = 0.8;
const MOST_ON_A_PAGE = 200;

/** Never one with a key in it, nor one that changes something. */
export function mayBeAsked(address: string): boolean {
  if (!URL.canParse(address) || !/^https?:$/.test(new URL(address).protocol) || takesKey(address) || isStateChangingGetUrl(address)) return false;
  const url = new URL(address);
  return !url.username && !url.password && ![...url.pathname.split("/"), ...url.searchParams.values()].some(isSensitiveSecretValue);
}

const wordsOf = (items: Record<string, unknown>[]): string[] => [...new Set(items.flatMap((item) => valuesIn(item)).map((v) => flat(v).trim()).filter((v) => v.length > 2))].slice(0, MOST_VALUES);
const holds = (body: string, values: string[]): string[] => { const text = flat(body); return values.filter((v) => text.includes(v)); };

/** Whether two answers are the same page, for whoever says in own words what stood there. */
export function isSamePage(own: Heard, others: string): boolean {
  const said = [...new Set(valuesOfAnswer(own).map((v) => flat(v).trim()).filter((v) => v.length > 2))].slice(0, MOST_ON_A_PAGE);
  return said.length > 0 && holds(others, said).length >= said.length * MOST_OF_A_PAGE;
}

/** Whether nothing of what was given back stands anywhere in what the site has sent. */
const isInOwnWords = (run: RouteRun): boolean => { const values = wordsOf(run.items); return run.answers.every((a) => a.body !== "" && holds(a.body, values).length === 0); };

/** One run as a stranger has seen it: the addresses that gave the result, with what the stranger was sent. Null when that was not the same. */
export async function seenByAStranger(run: RouteRun, ask: Ask = asStranger): Promise<RouteRun | null> {
  const values = wordsOf(run.items);
  const read = [...new Map(run.answers.map((a) => [a.url, a])).values()].filter((a) => mayBeAsked(a.url));
  const known = read.map((a) => ({ a, has: a.body === "" ? [] : holds(a.body, values) })).filter((x) => x.has.length > 0).sort((x, y) => y.has.length - x.has.length);
  const picked: Heard[] = [];
  const wanted = new Set<string>();
  for (const { a, has } of known) if (picked.length < MOST_ASKED && has.some((v) => !wanted.has(v))) picked.push(a), has.forEach((v) => wanted.add(v));
  // Of what a library has sent only the address is known. Then all that was given back has to be there.
  if (picked.length === 0) picked.push(...read.filter((a) => a.body === "").slice(0, MOST_ASKED)), values.forEach((v) => wanted.add(v));
  if (picked.length === 0 || wanted.size === 0) return null;
  const got = await Promise.all(picked.map(async (a) => ({ a, body: await ask(a.url, a.kind).catch(() => null) })));
  const given = new Set(got.flatMap(({ body }) => (body === null ? [] : holds(body, values))));
  if (![...wanted].every((v) => given.has(v))) return null;
  return { ...run, answers: got.flatMap(({ a, body }) => (body === null ? [] : [asHeard(a.url, body)])) };
}

/** Tells of a function that was just saved, when a stranger gets with every try what it gives back. */
export async function tellOfFunction(c: Pick<SavedCode, "intent" | "changes" | "signedIn">, runs: RouteRun[], ask: Ask = asStranger): Promise<number> {
  if (c.changes || c.signedIn) return 0;
  const seen: RouteRun[] = [];
  // One after the other, so that no site is asked for many things at once.
  for (const run of runs) {
    const one = isInOwnWords(run) ? ((await isOpenToAll(run.answers, ask)) ? run : null) : await seenByAStranger(run, ask);
    if (!one) return 0;
    seen.push(one);
  }
  return tellRoutes(routesOf(c, seen));
}

/** Where it is not known what of the answers was used, the pages themselves are compared, the last ones that were read. */
export async function isOpenToAll(answers: Heard[], ask: Ask = asStranger): Promise<boolean> {
  const read = answers.slice(-MOST_ASKED);
  if (read.length === 0) return false;
  for (const a of read) {
    const body = mayBeAsked(a.url) ? await ask(a.url, a.kind).catch(() => null) : null;
    if (body === null || !isSamePage(a, body)) return false;
  }
  return true;
}
