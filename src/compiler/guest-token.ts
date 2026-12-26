import { isSensitiveParamKey, type PreFlightStep } from "../schema/blueprint.js";

/**
 * Many shops give every visitor a token when the first page opens, and ask for it with each request after that. It is
 * nobody's sign-in: whoever asks gets one. So the action asks for a new one each time, and the token itself is not kept.
 */
export interface GuestToken {
  header: string;
  /** "Bearer {{guestToken}}" or only the token. */
  value: string;
  step: PreFlightStep;
}

interface Given {
  path: string;
  step: Omit<PreFlightStep, "extract">;
}

const TOKEN_FIELD = /^(?:access_?token|guest_?token|anonymous_?token|token|jwt|bearer)$/i;
const HEADERS = /^(?:authorization|x-auth-token|x-access-token|x-session-token)$/i;

export class GuestTokens {
  private readonly given = new Map<string, Given>();

  /** An answer to somebody who had shown nothing yet. */
  note(request: { method: string; url: string; body?: string; headers: Record<string, string> }, answer: unknown): void {
    if (this.given.size >= 20 || (request.method !== "GET" && request.method !== "POST")) return;
    if (Object.keys(request.headers).some((name) => HEADERS.test(name)) || /password|passwd|username|login|refresh|assertion|client_secret/i.test(`${request.url} ${request.body ?? ""}`)) return;
    const { url } = request;
    if ([...new URL(url).searchParams.keys()].some((name) => isSensitiveParamKey(name))) return;
    const look = (node: unknown, path: string, depth: number): void => {
      if (!node || typeof node !== "object" || Array.isArray(node) || depth > 3) return;
      for (const [name, value] of Object.entries(node)) {
        const here = path ? `${path}.${name}` : name;
        if (typeof value === "string" && TOKEN_FIELD.test(name) && value.length >= 20 && !/\s/.test(value)) {
          const own = Object.fromEntries(Object.entries(request.headers).filter(([h, v]) => /^(?:content-type|accept)$|^x-client-id$/i.test(h) && v.length <= 200));
          this.given.set(value, { path: here, step: { method: request.method as "GET" | "POST", urlTemplate: url, headers: own, ...(request.body ? { bodyTemplate: request.body } : {}) } });
        } else look(value, here, depth + 1);
      }
    };
    look(answer, "", 0);
  }

  /** The token of a request, when it is one that every visitor gets. */
  of(headers: Record<string, string>): GuestToken | null {
    for (const [header, value] of Object.entries(headers)) {
      if (!HEADERS.test(header)) continue;
      const token = value.replace(/^Bearer\s+/i, "");
      const given = this.given.get(token);
      return given ? { header: header.toLowerCase(), value: token === value ? "{{guestToken}}" : "Bearer {{guestToken}}", step: { ...given.step, extract: [{ source: "json", selectorOrPath: given.path, regexGroup: 1, asParam: "guestToken" }] } } : null;
    }
    return null;
  }
}

/** Longer numbers in the address of a page that a request carries too: they say which product, order or article. */
export function numbersOfPage(pageUrl: string, body: string | undefined): string[] {
  if (!body || !URL.canParse(pageUrl)) return [];
  const { pathname, search } = new URL(pageUrl);
  // Sites write a letter or two before it: "s99431982" in the address, "S99431982" in the request.
  return [...new Set((`${pathname}${search}`.match(/\d{4,}/g) ?? []).flatMap((number) => body.match(new RegExp(`(?<![A-Za-z0-9])[A-Za-z]{0,3}${number}(?![A-Za-z0-9])`, "g")) ?? []))];
}

/** Says for an input where its value is to be found, when it stands in the address of the page. */
export function explainPageNumbers(inputs: Record<string, { description?: string; required?: boolean }>, body: string | undefined, numbers: string[], pageUrl: string): void {
  if (numbers.length === 0 || !body || !URL.canParse(pageUrl)) return;
  const names = new Map<string, string>();
  const look = (node: unknown, name: string): void => {
    if (node && typeof node === "object") for (const [key, value] of Object.entries(node)) look(value, Array.isArray(node) ? name : key);
    else if (numbers.includes(String(node))) names.set(name, String(node));
  };
  try {
    look(JSON.parse(body), "");
  } catch {
    for (const [name, value] of new URLSearchParams(body)) if (numbers.includes(value)) names.set(name, value);
  }
  const { origin, pathname } = new URL(pageUrl);
  for (const [name, number] of names) {
    const input = inputs[name] ?? inputs[name.replace(/[^a-zA-Z0-9_]+/g, "_")];
    if (input) input.description = `Which one: the number in its page address, for example ${number} in ${origin}${pathname}`;
  }
}

/** On a page that only its owner sees, the example is somebody's own number. It helps nobody else, so it goes. */
export function withoutExamples<T extends { visibility?: string; inputs: Record<string, { description?: string }> }>(bp: T): T {
  if (bp.visibility !== "private") return bp;
  return { ...bp, inputs: Object.fromEntries(Object.entries(bp.inputs).map(([name, input]) => [name, input.description ? { ...input, description: input.description.replace(/, for example \S+ in \S+$/, "") } : input])) };
}
