import { buildRequestUrl } from "../engine/extractor.js";
import { isStateChangingGetUrl, namesSideEffect } from "../engine/safety-policy.js";
import { isSensitiveParamKey, isSensitiveSecretValue, sanitizeBlueprint, type Blueprint } from "../schema/blueprint.js";

/** The page answered, but the saved action no longer matches it. Missing pages, blocks, outages and logins are not that. */
export const PAGE_CHANGED_RE = /Schema verification failed/i;

function rootHost(raw: string): string {
  try {
    const host = new URL(raw.replace(/\{\{[^}]+\}\}/g, "x")).hostname.toLowerCase();
    return host.replace(/^www\./, "");
  } catch {
    return "";
  }
}

/** Pages worth re-reading for a broken action: where its browser recipe starts, then its own request URL. */
export function repairUrls(broken: Blueprint, params: Record<string, string | number | boolean>): string[] {
  const urls: string[] = [];
  const goto = broken.tier2_dom?.steps.find((s) => s.action === "goto");
  if (goto && goto.action === "goto") {
    urls.push(buildRequestUrl(goto.urlTemplate, undefined, params));
  }
  if (broken.tier1_http) {
    urls.push(buildRequestUrl(broken.tier1_http.urlTemplate, broken.tier1_http.queryParams, params));
  }
  return Array.from(new Set(urls.filter((u) => /^https?:\/\//i.test(u) && !u.includes("{{"))));
}

/** Discovery always names its search input `query`; keep the name existing callers already use. */
function renameQueryInput(proposal: Blueprint, inputName: string): Blueprint {
  if (inputName === "query" || !proposal.tier1_http) return proposal;
  const rename = (v: string) => v.replace(/\{\{\s*query\s*\}\}/g, `{{${inputName}}}`);
  const t1 = proposal.tier1_http;
  return {
    ...proposal,
    tier1_http: {
      ...t1,
      urlTemplate: rename(t1.urlTemplate),
      ...(t1.queryParams
        ? { queryParams: Object.fromEntries(Object.entries(t1.queryParams).map(([k, v]) => [k, rename(v)])) }
        : {}),
    },
  };
}

export function lostFields(names: string[]): string {
  return `the new version would lose: ${names.join(", ")}`;
}

/**
 * Turns a fresh proposal into the next version of an existing action, or explains why it must not be.
 * Callers keep the same id, inputs and output contract, and never silently lose a field they had.
 */
export function buildRepairedBlueprint(
  broken: Blueprint,
  proposal: Blueprint,
): { ok: true; blueprint: Blueprint; carriedFields: string[] } | { ok: false; reason: string } {
  if (!proposal.tier1_http) return { ok: false, reason: "no direct request found" };
  if (rootHost(proposal.tier1_http.urlTemplate) !== rootHost(broken.tier1_http?.urlTemplate ?? "")) {
    return { ok: false, reason: "the new request goes to a different host" };
  }
  const inputNames = Object.keys(broken.inputs).filter((k) => k !== "limit");
  if (inputNames.length > 1) {
    return { ok: false, reason: "actions with several inputs need a person to review" };
  }
  let next = inputNames[0] ? renameQueryInput(proposal, inputNames[0]) : proposal;
  const template = `${next.tier1_http!.urlTemplate} ${Object.values(next.tier1_http!.queryParams ?? {}).join(" ")}`;
  if (inputNames[0] && !template.includes(`{{${inputNames[0]}}}`)) {
    return { ok: false, reason: `the new request ignores the "${inputNames[0]}" input` };
  }
  // Discovery finds the list and its common fields. Keep the action's own rules for the rest; the live
  // check then has to show that they still return a value.
  const oldFields = broken.tier1_http?.fields ?? {};
  const carriedFields = Object.keys(oldFields)
    .filter((f) => !next.tier1_http!.fields?.[f])
    .sort();
  if (carriedFields.length > 0) {
    if (next.tier1_http!.responseType !== broken.tier1_http?.responseType) {
      return { ok: false, reason: lostFields(carriedFields) };
    }
    const kept = Object.fromEntries(carriedFields.map((f) => [f, oldFields[f]!]));
    next = { ...next, tier1_http: { ...next.tier1_http!, fields: { ...next.tier1_http!.fields, ...kept } } };
  }
  return {
    ok: true,
    carriedFields,
    // Everything the action already is (owner, visibility, inputs, contract) stays; only the request changes.
    blueprint: sanitizeBlueprint({
      ...broken,
      description: broken.description || next.description,
      tier1_http: next.tier1_http,
      version: broken.version + 1,
      source: "healed",
      telemetry: {
        ...broken.telemetry,
        heals: (broken.telemetry?.heals ?? 0) + 1,
        preferredMode: "direct",
        directFailStreak: 0,
        lastVerifiedAt: new Date().toISOString(),
      },
      updatedAt: new Date().toISOString(),
    }),
  };
}

/**
 * A page often holds several lists that all look right. The replacement is the same list only if it still
 * returns at least half of the records the action returned when it last worked.
 */
export function returnsSameList(before: string[], after: string[], mayHaveGrown = false): boolean {
  if (before.length === 0 || after.length === 0) return false;
  // A short list was a whole one. Nobody can tell whether more beside it is new or belongs to another list.
  if (!mayHaveGrown && before.length < 10 && after.length > before.length) return false;
  const known = new Set(before);
  const shared = new Set(after.filter((key) => known.has(key))).size;
  return shared / known.size >= 0.5;
}

/**
 * What a repair may open, and what an address may bring into a saved action. A repair looks around on its
 * own, so with someone's sign-in it opens only addresses that can be nothing but a list. Everything else is
 * left to the person or to the tools that ask them.
 */

/** Ends a sign-in, or changes something, in words that sites use for links. */
export const NEVER_FOLLOW =
  /(?:log|sign)[-_ ]?(?:out|off)|abmelden|kuendig|kündig|déconnexion|cerrar|logout|\uB85C\uADF8\uC544\uC6C3|\u30ED\u30B0\u30A2\u30A6\u30C8|delete|remove|unsubscribe|cancel|deactivate|checkout|\/cart\b/i;

const MORE_OPERATIONS = new Set(
  ("accept decline deny mark unmark share sharing unshare start stop pause resume claim assign unassign move merge toggle set unset switch change undo redo use redeem apply launch run retry " +
    "revert rollback rotate renew extend connect disconnect link unlink pair unpair block unblock mute unmute report flag pin unpin star unstar watch unwatch bid book hire order donate tip lock unlock impersonate verify").split(" "),
);

/** True when a path or a name has a word for doing something, in any of its parts. */
export function namesOperation(text: string): boolean {
  // "/orders" and "/bookings" are lists; "/order" and "/book" are what the button does.
  return namesSideEffect(text) || tokens(text).some((t) => MORE_OPERATIONS.has(t));
}

/** A sign-in page: getting there means that the session has ended. */
export const SIGN_IN_PATH = /\/(?:log-?in|sign-?in|sso|saml2?|oauth2?|auth(?:enticate|orize)?|session\/new|anmelden)(?:[/.?]|$)/i;

/** Words that addresses of lists are made of, besides those of the action itself. */
const LIST_WORDS = new Set(
  ("all list lists listing listings index overview home main dashboard catalog catalogue browse search searches find results result history recent latest " +
    "view views table tables page pages item items entry entries records row rows app apps portal my mine me account accounts customer client user users web site area " +
    "section category categories topic topics tags type types data report reports api rest v json html htm php aspx jsp en de fr es it ko ja us uk www").split(" "),
);
const PAGING_NAME = /^(?:page|p|pg|offset|start|from|skip|limit|count|size|rows|per_?page|page_?size|max_?results|hits_?per_?page|page_?number|page_?no)$/i;
const DISPLAY_NAME = /^(?:lang|language|locale|hl|sort|sort_?by|order|order_?by|dir|direction|view|tab|layout|format|type|category|scope|status|utf8)$/i;
/** Says which page of a list to show or how, with a value that can mean nothing else. */
export const isPagingOrDisplay = (name: string, value: string): boolean =>
  (PAGING_NAME.test(name) && /^\d{0,5}$/.test(value)) || (DISPLAY_NAME.test(name) && /^[\p{L}_-]{0,16}$/u.test(value) && !namesOperation(value));
const PERSON_NAME = /^(?:u|uid|user|user_?id|user_?name|account|account_?id|acct|customer|customer_?id|client_?id|member|member_?id|owner|email|e_?mail|mail|phone|name|login|session|session_?id|sid|visit|visitor|visitor_?id|device|device_?id|guest|cid|gid)$/i;
/** Fields people type a search into. A field for a reason, a name or an amount is none of these. */
const SEARCH_FIELD_NAME = /^(?:q|qs|query|search|search_?(?:term|query|text|word|phrase)|s|term|terms|keyword|keywords|kw|suche|suchbegriff|buscar|recherche)$/i;

function tokens(text: string): string[] {
  return text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean);
}

function decoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return "%";
  }
}

export interface AddressRules {
  /** Paths the action has today. */
  oldPaths: string[];
  /** The same paths as they are saved, with `{{input}}` where an input stands. */
  templates?: string[];
  /** Parameters of the action's own address, with the inputs of this run in them. */
  oldParams?: Record<string, string>;
  intent: string;
  /** Values of the inputs. Whoever runs the action chooses them, so by themselves they allow nothing. */
  inputs: string[];
}

/**
 * True when an address can only be a list: every word of its path was in the action's path, is what the
 * action lists, or is a word lists are named with. An input counts only where the action already has one, or
 * in a search field. Besides that there may be a page number, and on the action's own page how to show it.
 * The action's own parameters mean the same only for its own list: `email` filters orders, but sets an account.
 */
export function isPlainListAddress(raw: string, rules: AddressRules): boolean {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  if (url.username || url.password) return false;
  const path = decoded(url.pathname);
  const isOldPath = rules.oldPaths.includes(url.pathname);
  const oldParams = new Map(Object.entries(rules.oldParams ?? {}));
  if (NEVER_FOLLOW.test(`${path}${decoded(url.search)}`) || isStateChangingGetUrl(raw)) return false;
  const inputs = new Set(rules.inputs.map((v) => v.toLowerCase()));
  if (!isOldPath) {
    if (namesOperation(path)) return false;
    const templates = (rules.templates ?? rules.oldPaths).map((t) => t.split("/"));
    // "books" in list_books. The other words of a name say what is done, and anybody can name an action.
    const own = new Set([...templates.flat().filter((s) => !s.includes("{{")).flatMap((s) => tokens(decoded(s))), ...tokens(rules.intent).slice(-1)]);
    const parts = url.pathname.split("/");
    const isInputPlace = (part: string, i: number) =>
      inputs.has(decoded(part).toLowerCase()) && templates.some((t) => /^\{\{\s*\w+\s*\}\}$/.test(t[i] ?? "") && t[i - 1] === parts[i - 1]);
    if (!parts.every((part, i) => isInputPlace(part, i) || tokens(decoded(part)).every((w) => own.has(w) || own.has(w.replace(/s$/, "")) || LIST_WORDS.has(w)))) return false;
  }
  const isOwnList = isOldPath || (rules.templates ?? rules.oldPaths).some((t) => namesSameList(t, url.pathname));
  for (const [name, value] of url.searchParams) {
    if (isOwnList && oldParams.get(name)?.toLowerCase() === value.toLowerCase()) continue;
    if (inputs.has(value.toLowerCase()) && SEARCH_FIELD_NAME.test(name)) continue;
    if (PAGING_NAME.test(name) && /^\d{0,5}$/.test(value)) continue;
    if (isOldPath && DISPLAY_NAME.test(name) && /^[\p{L}_-]{0,16}$/u.test(value) && !namesOperation(value)) continue;
    return false;
  }
  return true;
}

/** Pages where something is set, not listed. */
const SETTING_WORDS = new Set(
  ("setting settings preference preferences option options config configuration security password passcode email emails mail phone address forward forwarding recovery " +
    "role roles permission permissions access admin admins webhook webhooks key keys token tokens secret secrets profile plan subscription notification notifications").split(" "),
);

/** `/orders` and `/account/orders`: both end with the same name, and it is no word that any list may have. */
function namesSameList(template: string, pathname: string): boolean {
  const last = (p: string) => decoded(p.split("/").filter(Boolean).at(-1) ?? "").toLowerCase();
  const name = last(template);
  if (name.includes("{{") || pathname.includes(";") || tokens(name).some((w) => SETTING_WORDS.has(w))) return false;
  return tokens(name).some((w) => /\p{L}/u.test(w) && !LIST_WORDS.has(w)) && name === last(pathname);
}

/** For a visitor without a sign-in: nothing that reads like an operation. */
export function isHarmlessForVisitor(raw: string): boolean {
  if (!URL.canParse(raw)) return false;
  const url = new URL(raw);
  return !NEVER_FOLLOW.test(`${decoded(url.pathname)}${decoded(url.search)}`) && !isStateChangingGetUrl(raw);
}

/** A value that means the same for everybody: a word or a small number, not a token, a person or a visit. */
export function isPlainValue(name: string, value: string): boolean {
  if (isSensitiveParamKey(name) || PERSON_NAME.test(name) || /token|nonce|csrf|xsrf|sig(?:nature)?$|hash|secret|key$|auth|session|visit/i.test(name)) return false;
  if (value.length > 60 || isSensitiveSecretValue(value)) return false;
  // Long runs of digits are numbers of someone or something; letters mixed with digits are mostly codes.
  if (/\d{5,}/.test(value) || /@/.test(value)) return false;
  return tokens(value).every((t) => /^\p{L}+$/u.test(t) || /^\d+$/.test(t) || (t.length <= 4 && /^\p{L}+\d+$/u.test(t)));
}

/** A path of a saved action: sections, not somebody's folder. Parts the action had before are fine. */
export function isPlainPath(pathname: string, oldPaths: string[]): boolean {
  const before = new Set(oldPaths.flatMap((p) => p.split("/")));
  return pathname
    .split("/")
    .every((part) => !part || part.includes("{{") || before.has(part) || (!isSensitiveSecretValue(decoded(part)) && !/\d{5,}|@|%/.test(decoded(part)) && decoded(part).length <= 60));
}

/** True when every value in a request body is plain or an input of the action. Anything unclear is not. */
export function isPlainBody(body: string): boolean {
  if (!/^\s*[[{]/.test(body)) {
    return [...new URLSearchParams(body)].every(([name, value]) => value.includes("{{") || isPlainValue(name, value));
  }
  let json: unknown;
  try {
    json = JSON.parse(body.replace(/\{\{json:\w+\}\}/g, '"{{}}"'));
  } catch {
    return false;
  }
  const walk = (value: unknown, name: string, depth: number): boolean => {
    if (depth > 8) return false;
    if (Array.isArray(value)) return value.length <= 50 && value.every((v) => walk(v, name, depth + 1));
    if (value && typeof value === "object") return Object.entries(value).every(([k, v]) => walk(v, k, depth + 1));
    if (value === null || typeof value === "boolean" || value === "{{}}") return true;
    // The text of a GraphQL question is code of the site, the same for everybody.
    if (name === "query" && typeof value === "string" && /^\s*(?:query\b|\{)/.test(value)) return value.length <= 8_000 && !/\d{5,}|@\w+\.\w/.test(value);
    return isPlainValue(name, String(value));
  };
  return walk(json, "", 0);
}

export interface SearchForm {
  /** Address the form leads to. */
  action: string;
  method: string;
  role?: string;
  field: { name: string; type: string };
  hidden: Array<[string, string]>;
}

/** The address of a site's own search for some words, or nothing when the form is for something else. */
export function searchAddress(form: SearchForm, words: string): string | null {
  if (form.method && !/^get$/i.test(form.method)) return null;
  if (!form.field.name) return null;
  const isSearch = form.role === "search" || form.field.type === "search" || SEARCH_FIELD_NAME.test(form.field.name);
  if (!isSearch || PERSON_NAME.test(form.field.name) || namesOperation(form.field.name)) return null;
  if (!URL.canParse(form.action)) return null;
  const url = new URL(form.action);
  if (NEVER_FOLLOW.test(url.pathname) || namesOperation(decoded(url.pathname))) return null;
  for (const [name, value] of form.hidden) {
    // A form that sends a token along is made for one visitor, and mostly to change something.
    if (value && !isPlainValue(name, value)) return null;
    if (value) url.searchParams.set(name, value);
  }
  url.searchParams.set(form.field.name, words);
  return isStateChangingGetUrl(url.toString()) ? null : url.toString();
}

function addressOf(bp: Pick<Blueprint, "tier1_http" | "tier2_dom">): string | undefined {
  const goto = bp.tier2_dom?.steps.find((s) => s.action === "goto");
  const raw = (bp.tier1_http?.urlTemplate ?? (goto?.action === "goto" ? goto.urlTemplate : undefined))?.replace(/\{\{[^}]+\}\}/g, "x");
  return raw && URL.canParse(raw) ? `${new URL(raw).host.replace(/^www\./, "")}${new URL(raw).pathname.replace(/\/+$/, "")}` : undefined;
}

/** The new place of an action that reads another address than before, for the person to know. */
export function movedTo(before: Pick<Blueprint, "tier1_http" | "tier2_dom">, after: Pick<Blueprint, "tier1_http" | "tier2_dom">): string | undefined {
  const now = addressOf(after);
  return now && now !== addressOf(before) ? now : undefined;
}
