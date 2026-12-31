import { isLocalhostAllowedByEnv } from "../engine/net-guard.js";
import { fetchPinnedPublicHttp } from "../engine/public-fetch.js";
import type { Heard } from "./saved-code.js";

export type Ask = (url: string, kind: Heard["kind"]) => Promise<string | null>;
/** Asks for an address like somebody who has never been there: without cookies, keys or headers of the person. */
export const asStranger: Ask = async (url, kind) => {
  const accept = kind === "json" ? "application/json" : "text/html,application/json;q=0.9,*/*;q=0.8";
  const r = await fetchPinnedPublicHttp({ url, timeoutMs: 4000, allowLocalhost: isLocalhostAllowedByEnv(), coalesce: false, headers: { accept } });
  return r.ok ? r.body : null;
};
