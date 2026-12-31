import type { APIRequestContext, APIResponse } from "playwright";
import { assertSafePublicUrl, isLocalhostAllowedByEnv, isLoopbackHost } from "../engine/net-guard.js";
import { readyToRun, runInBox } from "./outside.js";
import { asHeard, checkParams, plainContext, readAnswer, type CodeParams, type Heard, type SavedCode } from "./saved-code.js";

/**
 * A function that others run as well. It is tried on the server under the limits that it has here, so both go through
 * this one piece of code: it reads by GET, without a page, a file or a sign-in, and asks nobody but who is in `asks`.
 */
export interface SharedCode extends Pick<SavedCode, "domain" | "inputs" | "returns" | "code"> {
  /** "GET api.example.org", for every host that it asks. */
  asks?: string[];
}
export interface SharedRun {
  ok: boolean;
  items: Record<string, unknown>[];
  error?: string;
  errorCode?: "WRONG_INPUTS" | "CODE_NOT_READABLE" | "NOT_ALLOWED" | "CODE_FAILED" | "WRONG_ANSWER";
  /** What was asked for, in the form of `asks`. */
  asked: string[];
  ms: number;
}
export interface RunSharedOptions {
  timeoutMs?: number;
  heard?: (answer: Heard) => void;
  /** One more question before each request: robots.txt on the server, the person's own rules here. Says why not. */
  mayAsk?: (url: string) => string | null | Promise<string | null>;
  signal?: AbortSignal;
}

const NOTHING_ELSE = "a shared function has fetch and nothing else: no page, no files, no send()";
const ONLY_GET = "a shared function only reads: GET, without a body";
const MOST_REDIRECTS = 5;
const askOf = (url: string): string => `GET ${new URL(url).hostname}`;

export async function runShared(fn: SharedCode, input: CodeParams, opts: RunSharedOptions = {}): Promise<SharedRun> {
  const t0 = Date.now();
  const asked = new Set<string>();
  let refused: string | null = null;
  const end = (r: Omit<SharedRun, "asked" | "ms">): SharedRun => ({ ...r, asked: [...asked], ms: Date.now() - t0 });
  const no = (errorCode: SharedRun["errorCode"], error: string): SharedRun => end({ ok: false, items: [], errorCode, error });
  const files = Object.keys(fn.inputs).filter((k) => fn.inputs[k]!.file);
  const wrong = files.length > 0 ? `${files.join(", ")} would be a file, and ${NOTHING_ELSE}` : checkParams(fn.inputs, input).error;
  if (wrong) return no("WRONG_INPUTS", wrong);
  try {
    readyToRun(fn.code);
  } catch (err) {
    return no("CODE_NOT_READABLE", (err as Error).message);
  }

  const mayGo = async (url: string): Promise<void> => {
    const ask = askOf(url);
    const { protocol, port, hostname } = new URL(url);
    // "GET host" says neither of the two. A site on this computer is asked only where that is allowed explicitly.
    const isLocal = isLocalhostAllowedByEnv() && isLoopbackHost(hostname);
    const why = (protocol !== "https:" || port) && !isLocal ? `only https is asked, without a port: ${url.slice(0, 200)}` : fn.asks && !fn.asks.includes(ask) ? `${hostname} is not among the places that this function asks (${fn.asks.join(", ")})` : await opts.mayAsk?.(url);
    if (why) throw new Error((refused = why));
    await assertSafePublicUrl(url, { allowLocalhost: isLocal }).catch((err: Error) => { throw new Error((refused = err.message)); });
    asked.add(ask);
  };
  let context: APIRequestContext | undefined;
  /** The box comes here for each step on the way, so each is a place that has to be allowed. */
  const step = async (url: string, o: { method: string; headers?: Record<string, string>; data?: unknown }): Promise<APIResponse> => {
    if (o.data !== undefined) throw new Error(ONLY_GET);
    await mayGo(url);
    context ??= await plainContext();
    return context.fetch(url, { method: o.method, maxRedirects: 0, ...(o.headers ? { headers: o.headers } : {}) });
  };
  const hearing: Promise<void>[] = [];
  try {
    const r = await runInBox(fn.code, {
      page: async () => { throw new Error(NOTHING_ELSE); },
      plainFetch: async () => ({ fetch: step }) as unknown as APIRequestContext,
      whyNotByFetch: ONLY_GET,
      noFiles: NOTHING_ELSE,
      mostRedirects: MOST_REDIRECTS,
      onSend: async () => { throw new Error(NOTHING_ELSE); },
      input,
      timeoutMs: opts.timeoutMs ?? 30_000,
      ...(opts.signal ? { signal: opts.signal } : {}),
      ...(opts.heard ? { heard: (url, a) => void hearing.push(a.text().then((body) => opts.heard!(asHeard(url, body)), () => {})) } : {}),
    });
    await Promise.all(hearing);
    if (!r.ok) return no([refused, NOTHING_ELSE, ONLY_GET].some((why) => why && r.error?.includes(why)) ? "NOT_ALLOWED" : "CODE_FAILED", r.error ?? "no answer");
    const read = readAnswer(r.value, fn.returns, input);
    return "items" in read ? end({ ok: true, items: read.items }) : no("WRONG_ANSWER", read.error);
  } finally {
    await context?.dispose().catch(() => {});
  }
}
