import { buildRequestUrl } from "../engine/extractor.js";
import { isLocalhostAllowedByEnv } from "../engine/net-guard.js";
import { isSameFirstPartySite } from "../engine/public-fetch.js";
import { runStaticActionBot, type CandidateBlueprintEntry } from "./action-bot.js";

/**
 * Whoever asks knows the site and what to look for, and seldom the address of its search. Most sites say it themselves:
 * in a note for search engines, or by the form on their page. That is read without a browser, and what it leads to is
 * looked at like any other page. Nothing here says that the answer is right.
 */

type Opts = { allowLocalhost?: boolean; policyCheck?: (url: string, actionKind: "read" | "write") => void };

const LOOK_MS = 6_000;
/** The note for search engines names the search alone. A form can be one of several. */
const SOURCES = ["jsonld", "html_form"];

const words = (text: string) => text.toLowerCase().normalize("NFKC").replace(/[^\p{L}\p{N}]+/gu, " ").trim();

/** Whether an address already asks for this. */
export function asksFor(address: string, word: string): boolean {
  let said = address.replace(/\+/g, " ");
  try {
    said = decodeURIComponent(said);
  } catch {
    // An address can hold a lone percent sign.
  }
  return ` ${words(said)} `.includes(` ${words(word)} `);
}

function addressOf(found: CandidateBlueprintEntry, word: string): string | null {
  const bp = found.blueprint;
  const t1 = bp?.tier1_http;
  const needed = Object.entries(bp?.inputs ?? {}).filter(([, input]) => input.required);
  if (!bp || !t1 || bp.actionKind === "write" || (t1.method ?? "GET") !== "GET" || needed.length !== 1 || needed[0]![1].type !== "string") return null;
  const params = Object.fromEntries(Object.entries(bp.inputs).flatMap(([name, input]) => (name === needed[0]![0] ? [[name, word]] : input.default !== undefined && input.default !== "sample" ? [[name, input.default]] : [])));
  const address = buildRequestUrl(t1.urlTemplate, t1.queryParams, params);
  return URL.canParse(address) && asksFor(address, word) ? address : null;
}

/** The address where a site answers this search, as the site itself gives it, or null when it says nothing about it. */
export async function searchPlace(url: string, word: string, opts: Opts = {}): Promise<string | null> {
  if (!word.trim() || word.length > 120) return null;
  const report = await runStaticActionBot({ url, verifyCandidates: false, maxScripts: 0, totalTimeoutMs: LOOK_MS, allowLocalhost: opts.allowLocalhost ?? isLocalhostAllowedByEnv(), ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}) }).catch(() => null);
  const all = report?.ok ? [...report.candidateBlueprints, ...report.rejectedCandidates] : [];
  for (const source of SOURCES) {
    for (const found of all) {
      if (found.source !== source || !/search/.test(found.blueprint?.intent ?? "")) continue;
      const address = addressOf(found, word.trim());
      if (address && isSameFirstPartySite(new URL(address).hostname, new URL(url).hostname)) return address;
    }
  }
  return null;
}
