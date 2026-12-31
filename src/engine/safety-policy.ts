import fs from "node:fs";
import { isOfflineEnv } from "../config/user-config.js";
import type { Blueprint, DomStep } from "../schema/blueprint.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";

const WRITE_INTENT_PREFIX_RE =
  /^(?:add|create|update|delete|remove|submit|post|save|rename|edit|set|send|star|follow|archive|publish|invite|assign|checkout|buy|pay|cancel|login|logout|signin|signup|signout|sign|register|purchase|unsubscribe|mutate)(?:[_./:\-\s]|$)/i;
// Supports both lowerCamel (`updateProfile`) and PascalCase (`UpdateProfile`, `CreateTask`, `DeleteItem`)
const WRITE_INTENT_CAMEL_RE =
  /^(?:[Aa]dd|[Cc]reate|[Uu]pdate|[Dd]elete|[Rr]emove|[Ss]ubmit|[Pp]ost|[Ss]ave|[Rr]ename|[Ee]dit|[Ss]et|[Ss]end|[Ss]tar|[Ff]ollow|[Aa]rchive|[Pp]ublish|[Ii]nvite|[Aa]ssign|[Cc]heckout|[Bb]uy|[Pp]ay|[Cc]ancel|[Ll]ogin|[Ll]ogout|[Ss]ignin|[Ss]ignup|[Ss]ignout|[Ss]ign|[Rr]egister|[Pp]urchase|[Uu]nsubscribe|[Mm]utate)[A-Z]/;

/**
 * Unified write-intent classifier shared across CLI, MCP, Recorder, and Runner run-on-miss
 * so mutating/edit/auth intents are never compiled as read-only HTTP discovery blueprints.
 */
export function isWriteIntentName(intent: string): boolean {
  const trimmed = intent.trim();
  return WRITE_INTENT_PREFIX_RE.test(trimmed) || WRITE_INTENT_CAMEL_RE.test(trimmed);
}

const READ_SEARCH_PATH_TOKEN_RE =
  /(?:^|[/._-])(?:search|query|find|lookup|filter|results|catalog|browse|suggest|autocomplete|searchresults)(?:$|[/._-])/i;
const FORM_SEARCH_QUERY_KEY_RE =
  /^(?:q|query|search|search_?query|search_?term|search_?text|keyword|keywords|term|terms|s|k|kw|find|filter)$/i;
const FORM_BENIGN_SEARCH_AUX_KEY_RE =
  /^(?:page|p|limit|per_?page|page_?size|size|offset|from|start|sort|sort_?by|order|dir|direction|filter|filters|facet|facets|category|cat|type|mode|view|lang|locale|hl|gl|utf8|submit|btn[a-z0-9_]*|go|csrf[a-z0-9_]*|_csrf|authenticity_token|__viewstate[a-z0-9_]*|__event[a-z0-9_]*|__requestverificationtoken|action|op|operation|operationName|cmd|command|method|intent)$/i;
const READ_SEARCH_OP_VALUE_RE =
  /^(?:search|query|find|lookup|filter|list|browse|catalog|suggest|autocomplete|fetch|get|read|search_?[a-z0-9_]+|list_?[a-z0-9_]+|get_?[a-z0-9_]+)$/i;

/**
 * Recognizes read-only search/filter POST form & JSON submissions (such as `/SearchResults.aspx`
 * with `q=boots` or `{"action":"search","query":"boots"}`) so write-intent compilation never
 * misclassifies a search request as a mutating write action.
 */
export function isLikelyReadOnlySearchPost(opts: {
  url?: string;
  bodyTemplate?: string;
  queryParams?: Record<string, string>;
}): boolean {
  const urlStr = opts.url ?? "";
  let pathname = urlStr.split("?")[0] ?? "";
  try {
    pathname = new URL(urlStr).pathname;
  } catch {
    // keep raw path portion
  }
  const splitCamelPath = pathname.replace(/([a-z0-9])([A-Z])/g, "$1_$2");
  if (MUTATING_ENDPOINT_RE.test(splitCamelPath) || COMPOUND_MUTATING_VERB_RE.test(pathname)) {
    return false;
  }
  const body = (opts.bodyTemplate ?? "").trim();
  if (body && GRAPHQL_MUTATION_RE.test(body)) {
    return false;
  }
  // Inspect JSON and urlencoded body keys for mutating verbs or pure search/query fields
  let hasSearchBodyKey = false;
  let hasExplicitSearchOp = false;
  let allBodyKeysSearchBenign = false;
  if (body && body.startsWith("{")) {
    try {
      const parseable = body
        .replace(/\{\{json:[^}]+\}\}/g, "0")
        .replace(/([:,\[]\s*)\{\{[^}]+\}\}(\s*[,}\]])/g, "$10$2");
      const parsed = JSON.parse(parseable) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const entries = Object.entries(parsed as Record<string, unknown>);
        if (entries.length > 0) {
          allBodyKeysSearchBenign = true;
          for (const [rawK, rawV] of entries) {
            const cleanK = rawK.trim();
            const cleanV = typeof rawV === "string" ? rawV.trim() : "";
            if (
              /^(?:create|add|insert|update|edit|modify|delete|remove|destroy|transfer|charge|refund|checkout|order|purchase|cancel|password|card_?number|mutation|mutate|write|upsert|patch|put|submit|publish)$/i.test(
                cleanK,
              ) ||
              COMPOUND_MUTATING_VERB_RE.test(cleanK)
            ) {
              return false;
            }
            if (/^(?:action|op|operation|operationName|cmd|command|method|intent|type|mode)$/i.test(cleanK)) {
              if (cleanV && (MUTATING_ENDPOINT_RE.test(cleanV) || COMPOUND_MUTATING_VERB_RE.test(cleanV))) {
                return false;
              }
              if (cleanV && READ_SEARCH_OP_VALUE_RE.test(cleanV)) {
                hasExplicitSearchOp = true;
              }
            }
            if (/^(?:query|graphql)$/i.test(cleanK) && cleanV && GRAPHQL_MUTATION_RE.test(cleanV)) {
              return false;
            }
            if (FORM_SEARCH_QUERY_KEY_RE.test(cleanK)) {
              hasSearchBodyKey = true;
            } else if (!FORM_BENIGN_SEARCH_AUX_KEY_RE.test(cleanK)) {
              allBodyKeysSearchBenign = false;
            }
          }
        }
      }
    } catch {
      // malformed JSON -> do not treat as read-only search
    }
  } else if (body && !body.startsWith("[") && body.includes("=")) {
    const pairs = body.split("&").filter(Boolean);
    if (pairs.length > 0) {
      allBodyKeysSearchBenign = true;
      for (const pair of pairs) {
        const eqIdx = pair.indexOf("=");
        const rawK = eqIdx >= 0 ? pair.slice(0, eqIdx) : pair;
        const rawV = eqIdx >= 0 ? pair.slice(eqIdx + 1) : "";
        let k = rawK;
        let v = rawV;
        try {
          k = decodeURIComponent(rawK.replace(/\+/g, " "));
          v = decodeURIComponent(rawV.replace(/\+/g, " "));
        } catch {
          // keep raw
        }
        const cleanK = k.trim();
        const cleanV = v.trim();
        if (
          /^(?:delete|remove|transfer|charge|refund|checkout|cancel|password|card_?number|mutation)$/i.test(cleanK) ||
          (/^(?:action|op|operation|cmd|command|method|intent)$/i.test(cleanK) &&
            (MUTATING_ENDPOINT_RE.test(cleanV) || COMPOUND_MUTATING_VERB_RE.test(cleanV)))
        ) {
          return false;
        }
        if (
          /^(?:action|op|operation|cmd|command|method|intent)$/i.test(cleanK) &&
          cleanV &&
          READ_SEARCH_OP_VALUE_RE.test(cleanV)
        ) {
          hasExplicitSearchOp = true;
        }
        if (FORM_SEARCH_QUERY_KEY_RE.test(cleanK)) {
          hasSearchBodyKey = true;
        } else if (!FORM_BENIGN_SEARCH_AUX_KEY_RE.test(cleanK)) {
          allBodyKeysSearchBenign = false;
        }
      }
    }
  }
  if (READ_SEARCH_PATH_TOKEN_RE.test(splitCamelPath)) {
    return true;
  }
  if ((hasSearchBodyKey || hasExplicitSearchOp) && allBodyKeysSearchBenign) {
    return true;
  }
  return false;
}

const STRICT_LOOKUP_PATH_TOKEN_RE =
  /(?:^|[/._-])(?:search|query|find|lookup|filter|suggest|autocomplete|searchresults|resolve)(?:$|[/._-])/i;

/**
 * Strict affirmative classifier for unclassified/observed POST requests (used by the
 * session recorder and automatic multi-step chain compiler). Unlike `isReplaySafeHttpRequest`,
 * this NEVER treats HTTP 201 creation responses or ambiguous REST collection endpoints
 * (`POST /api/products`, `POST /api/items`, `POST /api/records`, `POST /api/jobs`) as
 * read-only lookups: requiring affirmative GraphQL read-query or search/lookup evidence.
 */
export function isStrictReadOnlyLookupPost(opts: {
  method?: string;
  status?: number;
  url?: string;
  bodyTemplate?: string;
  queryParams?: Record<string, string>;
}): boolean {
  if ((opts.method ?? "GET").toUpperCase() !== "POST") return false;
  if (opts.status === 201) return false;
  if (
    !isReplaySafeHttpRequest({
      method: "POST",
      actionKind: "read",
      urlTemplate: opts.url,
      bodyTemplate: opts.bodyTemplate,
      queryParams: opts.queryParams,
      attestedReadOnlyPost: true,
    })
  ) {
    return false;
  }
  const body = (opts.bodyTemplate ?? "").trim();
  if (body.startsWith("{") || body.startsWith("[")) {
    try {
      const parseable = body
        .replace(/\{\{json:[^}]+\}\}/g, "0")
        .replace(/([:,\[]\s*)\{\{[^}]+\}\}(\s*[,}\]])/g, "$10$2");
      const parsed = JSON.parse(parseable) as unknown;
      const isGqlReadObj = (o: unknown): boolean => {
        if (!o || typeof o !== "object" || Array.isArray(o)) return false;
        const rec = o as Record<string, unknown>;
        if (typeof rec.query !== "string") return false;
        const q = rec.query.trim();
        return !GRAPHQL_MUTATION_RE.test(q) && (GRAPHQL_QUERY_RE.test(q) || q.startsWith("{"));
      };
      if (Array.isArray(parsed)) {
        if (parsed.length > 0 && parsed.every(isGqlReadObj)) return true;
      } else if (isGqlReadObj(parsed)) {
        return true;
      }
    } catch {
      // ignore non-JSON
    }
  }
  let pathname = (opts.url ?? "").split("?")[0] ?? "";
  try {
    pathname = new URL(opts.url ?? "").pathname;
  } catch {
    // keep raw path portion
  }
  const splitCamelPath = pathname.replace(/([a-z0-9])([A-Z])/g, "$1_$2");
  if (STRICT_LOOKUP_PATH_TOKEN_RE.test(splitCamelPath)) {
    return true;
  }
  if (body && isLikelyReadOnlySearchPost({ url: "", bodyTemplate: body, queryParams: opts.queryParams })) {
    return true;
  }
  return false;
}

export function hasInteractiveDomWriteSurface(bp: Blueprint): boolean {
  return Boolean(
    bp.tier2_dom?.steps?.some((s) => s.action === "click" || s.action === "press"),
  );
}

/**
 * Unified maximum extraction limit shared across first-run direct-HTTP discovery and saved blueprint
 * replay so high caller limits like `10001` return identical counts Cold and Warm.
 */
export const MAX_EXTRACTION_LIMIT = 10_000;

/**
 * Shared read-path `params.limit` / `opts.limit` validator used identically by Cold `autoTier15OnMiss`,
 * Warm blueprint execution, and in-tab browser preparation.
 * Rejects booleans, whitespace-only strings, non-finite values, zero/negative values, and
 * non-integers (`2.4`) consistently with `INVALID_PARAM`.
 */
export function parseStrictReadLimitParam(
  rawLimit: unknown,
): { ok: true; provided: false } | { ok: true; provided: true; value: number } | { ok: false; error: string } {
  if (rawLimit === undefined || rawLimit === "") {
    return { ok: true, provided: false };
  }
  if (
    rawLimit === null ||
    typeof rawLimit === "boolean" ||
    typeof rawLimit === "object" ||
    (typeof rawLimit === "string" && rawLimit.trim() === "")
  ) {
    return { ok: false, error: `Parameter "limit" must be a positive integer, got "${String(rawLimit)}"` };
  }
  const n = Number(rawLimit);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < 1) {
    return { ok: false, error: `Parameter "limit" must be a positive integer, got "${String(rawLimit)}"` };
  }
  return { ok: true, provided: true, value: n };
}

/**
 * Normalizes caller-provided parameters consistently across direct HTTP execution,
 * in-tab browser execution, CLI, MCP, write approval, and write fingerprinting:
 * 1) Applies symmetric `q <-> query` alias normalization against declared blueprint inputs
 *    (treating whitespace-only values identically to empty strings and removing undeclared aliases).
 * 2) Materializes explicit read-only `opts.limit` into a declared `limit` input ONLY for
 *    non-write, non-interactive-DOM blueprints when `limitIsDisplayOnly` is not set (never on writes,
 *    never on interactive click/press/submit DOM recipes, never from implicit CLI/MCP defaults,
 *    and never from MCP `INTERNAL_SCAN_LIMIT`).
 */
export function normalizeBlueprintProvidedParams(
  bp: Blueprint,
  providedParams: Record<string, string | number | boolean | undefined> = {},
  opts?: {
    limit?: number;
    limitIsDisplayOnly?: boolean;
    isEffectiveWrite?: boolean;
  },
): Record<string, string | number | boolean | undefined> {
  const out: Record<string, string | number | boolean | undefined> = { ...providedParams };
  const inputs = bp.inputs ?? {};
  const isBlankParam = (v: unknown): boolean =>
    v === undefined || (typeof v === "string" && v.trim() === "");
  // Symmetric `q <-> query` alias normalization:
  // Treat whitespace-only values as blank and remove the undeclared alias key so
  // `{ q: "boots" }`, `{ query: "  ", q: "boots" }`, and `{ query: "boots" }` match identically.
  if ("query" in inputs && !("q" in inputs)) {
    if (isBlankParam(out.query) && !isBlankParam(out.q)) {
      out.query = typeof out.q === "string" ? out.q.trim() : out.q;
    }
    delete out.q;
  } else if ("q" in inputs && !("query" in inputs)) {
    if (isBlankParam(out.q) && !isBlankParam(out.query)) {
      out.q = typeof out.query === "string" ? out.query.trim() : out.query;
    }
    delete out.query;
  }
  // Strictly separate write & interactive-DOM parameters from display/extraction/scan limits:
  // NEVER copy opts.limit into a write blueprint, interactive DOM recipe, or when display/scan-only.
  const disallowDisplayLimit =
    Boolean(opts?.isEffectiveWrite) ||
    bp.actionKind === "write" ||
    isEffectiveWriteBlueprint(bp, out) ||
    hasInteractiveDomWriteSurface(bp);
  if (
    !disallowDisplayLimit &&
    !opts?.limitIsDisplayOnly &&
    opts?.limit !== undefined &&
    Number.isFinite(opts.limit) &&
    opts.limit > 0 &&
    "limit" in inputs &&
    (out.limit === undefined || out.limit === "")
  ) {
    out.limit = opts.limit;
  }
  return out;
}

/**
 * Checks whether an OS process PID is currently alive (ESRCH = dead, EPERM/success = alive).
 */
export function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

/**
 * Safely reclaims a lock file ONLY if its recorded owner PID is confirmed dead (ESRCH),
 * OR if the lock file has no valid PID and is older than `staleMs`.
 * NEVER steals an exclusive lock from a live OS process regardless of lock age!
 */
export function tryReclaimDeadLockFile(lockPath: string, staleMs: number): boolean {
  let st: fs.Stats;
  try {
    st = fs.statSync(lockPath);
  } catch {
    return true; // released concurrently
  }
  let content = "";
  try {
    content = fs.readFileSync(lockPath, "utf-8").trim();
  } catch {
    return false;
  }
  const pidMatch = /^(\d+)(?::|$)/.exec(content);
  if (pidMatch) {
    const ownerPid = Number(pidMatch[1]);
    if (isPidAlive(ownerPid)) {
      return false;
    }
    try {
      const st2 = fs.statSync(lockPath);
      if (st2.ino !== st.ino) return false;
      fs.unlinkSync(lockPath);
      return true;
    } catch {
      return false;
    }
  }
  if (Date.now() - st.mtimeMs > staleMs) {
    try {
      const st2 = fs.statSync(lockPath);
      if (st2.ino !== st.ino) return false;
      fs.unlinkSync(lockPath);
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * Releases a lock file ONLY if its on-disk ownership token still matches ours,
 * guaranteeing one process never unlinks another process's lock.
 */
export function releaseOwnedLockFile(lockPath: string, token: string): void {
  try {
    const cur = fs.readFileSync(lockPath, "utf-8").trim();
    if (cur === token) {
      fs.unlinkSync(lockPath);
    }
  } catch {
    // ignore if already unlinked
  }
}

const STRICT_ISO_TS_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;
const MIN_STRICT_EPOCH_MS = 946_684_800_000; // 2000-01-01T00:00:00Z

/**
 * Strictly parses calendar-valid ISO-8601 timestamps (with explicit Z or ±HH:MM offset).
 * Rejects numeric coercion ("1"), JS calendar rollovers ("2023-02-29", "2024-02-31"),
 * non-strings, arrays, pre-2000 dates, and non-finite/infinity values.
 */
export function parseStrictIsoTimestampMs(raw: unknown): number | null {
  if (typeof raw !== "string") return null;
  const m = STRICT_ISO_TS_RE.exec(raw);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (
    year < 2000 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return null;
  }
  const probe = new Date(Date.UTC(year, month - 1, day));
  if (
    probe.getUTCFullYear() !== year ||
    probe.getUTCMonth() !== month - 1 ||
    probe.getUTCDate() !== day
  ) {
    return null;
  }
  const tz = m[8]!;
  if (tz !== "Z") {
    const tzH = Number(tz.slice(1, 3));
    const tzM = Number(tz.slice(4, 6));
    if (tzH > 23 || tzM > 59) return null;
  }
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms) || ms < MIN_STRICT_EPOCH_MS) return null;
  return ms;
}

/**
 * Unified safety, offline, write-risk, replay-idempotency, and Zero-PCI policy
 * shared across Direct HTTP execution, DOM fallback, Self-Heal, Compiler/Recorder,
 * LLM Synthesizer, MCP server, and Drift Canary workers.
 */

export function isOfflineMode(explicitOffline?: boolean): boolean {
  if (explicitOffline !== undefined) return explicitOffline;
  return isOfflineEnv();
}

export function assertNetworkAllowed(
  context: string,
  explicitOffline?: boolean,
): void {
  if (isOfflineMode(explicitOffline)) {
    throw new Error(
      `OFFLINE_BLOCKED: Network access blocked in offline mode (${context}). Disable --offline / WEBRAIL_OFFLINE to permit network traffic.`,
    );
  }
}

export function isMutatingHttpMethod(method?: string): boolean {
  const upper = (method ?? "GET").toUpperCase();
  return (
    upper === "POST" ||
    upper === "PUT" ||
    upper === "PATCH" ||
    upper === "DELETE"
  );
}

const MUTATING_ENDPOINT_RE =
  /(?:^|[/._-])(create|add|insert|new|update|edit|modify|set|save|put|patch|delete|del|remove|destroy|drop|archive|submit|apply|send|post|publish|checkout|order|purchase|pay|payment|charge|refund|transfer|withdraw|deposit|book|reserve|cancel|approve|reject|revoke|invite|join|leave|login|logout|signin|signup|register|reset|password|token|cart|basket|subscribe|unsubscribe|follow|unfollow|like|star|vote|comment|reply|upload|import|export|trigger|execute|run|webhook|mutate|write|upsert)(?:$|[/._-])/i;

// Matches compound camelCase / PascalCase / snake_case mutation names (e.g. createOrder, CreateOrder, delete_item, placeOrder, addToCart)
// without false-matching read-only nouns like ApiJobPosting or questionList.
const COMPOUND_MUTATING_VERB_RE =
  /(?:^|[/._-])(?:[Cc]reate|[Aa]dd|[Ii]nsert|[Uu]pdate|[Ee]dit|[Mm]odify|[Ss]et|[Ss]ave|[Pp]ut|[Pp]atch|[Dd]elete|[Rr]emove|[Dd]estroy|[Dd]rop|[Aa]rchive|[Ss]ubmit|[Ss]end|[Pp]ublish|[Cc]heckout|[Pp]lace|[Pp]urchase|[Pp]ay|[Cc]harge|[Rr]efund|[Tt]ransfer|[Ww]ithdraw|[Dd]eposit|[Bb]ook|[Rr]eserve|[Cc]ancel|[Aa]pprove|[Rr]eject|[Rr]evoke|[Ii]nvite|[Rr]egister|[Rr]eset|[Ss]ubscribe|[Uu]nsubscribe|[Uu]pload|[Tt]rigger|[Ee]xecute|[Mm]utate|[Ww]rite|[Uu]psert)(?:[A-Z_][a-zA-Z0-9]*)/;

const READ_SAFE_ENDPOINT_RE =
  /(?:^|[/._-])(search|query|find|lookup|list|filter|fetch|get|read|browse|catalog|products|jobs|items|records|results|graphql|suggest|autocomplete|facets|availability|rates|quote|pricing|check|verify|status|summary|detail|details|info|report|safer|snapshot)(?:$|[/._-])/i;

const GRAPHQL_MUTATION_RE = /\bmutation\b/i;
const GRAPHQL_QUERY_RE = /\bquery\b/i;

/** Path verbs that change state but are not covered by `MUTATING_ENDPOINT_RE`. */
const TRANSACTION_PATH_RE =
  /(?:^|[/._-])(?:accept|activate|assign|ban|bid|block|buy|claim|close|confirm|deactivate|decline|disable|donate|enable|grant|kill|lock|mark|merge|mute|pause|place|purge|reboot|redeem|restart|restore|resume|rotate|share|start|stop|terminate|tip|trash|unassign|unblock|unlock|void|wipe)(?:$|[/._-])/i;

/** Collection names under which a bare POST conventionally creates a resource. */
const CREATABLE_COLLECTION_RE = /^(?:products|jobs|items|records|catalog|list)$/i;

/** Path segments that identify a resource or API version rather than an operation. */
const ID_OR_VERSION_SEGMENT_RE =
  /^(?:v\d+(?:\.\d+)*|\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,}|x)$/i;

/**
 * True when a read-labelled POST targets a lookup endpoint. The operation is taken from the last
 * meaningful path segment, so a read-looking parent (`/products/1/buy`) never vouches for the
 * action underneath it. A bare collection POST (`/api/items`) needs search-shaped input as well.
 */
function isReadOperationPath(
  pathname: string,
  opts: { bodyTemplate?: string; queryParams?: Record<string, string> },
): boolean {
  const split = pathname.replace(/([a-z0-9])([A-Z])/g, "$1_$2");
  if (TRANSACTION_PATH_RE.test(split)) return false;
  if (STRICT_LOOKUP_PATH_TOKEN_RE.test(split)) return true;
  const segments = split.split("/").filter((s) => s && !ID_OR_VERSION_SEGMENT_RE.test(s));
  const last = segments[segments.length - 1];
  if (!last || !READ_SAFE_ENDPOINT_RE.test(last)) return false;
  if (CREATABLE_COLLECTION_RE.test(last)) {
    return isLikelyReadOnlySearchPost({
      url: "",
      bodyTemplate: opts.bodyTemplate,
      queryParams: opts.queryParams,
    });
  }
  return true;
}

const STATE_CHANGING_GET_SEGMENT_RE =
  /^(?:del|delete|remove|destroy|purge|unsubscribe|revoke|deactivate|cancel|approve|reject|transfer|withdraw|purchase|buy|refund|donate|logout|log_?out|signout|sign_?out)(?:_[a-z0-9_]+)?$/i;
/** Cheap first look: without one of these words (or an escape that could hide one) nothing matches. */
const STATE_CHANGING_HINT_RE =
  /%|del|remove|destroy|purge|unsub|revoke|deactiv|cancel|approve|reject|transfer|withdraw|purchase|buy|refund|donate|log-?_?out|sign-?_?out/i;
/** What an operation does when its name begins like this: `deleteTask`, `tasks.archiveOld`, `set_email`. */
const CHANGE_FIRST_WORD_RE =
  /^(?:accept|activate|add|approve|archive|assign|ban|buy|cancel|charge|claim|clear|commit|confirm|create|deactivate|decline|del|delete|deposit|destroy|disable|dismiss|donate|drop|edit|empty|enable|finish|grant|insert|invite|kill|logout|mark|merge|modify|move|mutate|mute|pause|purge|put|patch|pay|publish|purchase|redeem|refund|register|reject|remove|rename|reset|restart|restore|resume|revoke|rotate|save|schedule|send|set|signout|submit|subscribe|terminate|transfer|trash|unarchive|unassign|unblock|unfollow|unlock|unmute|unpublish|unsubscribe|update|upload|upsert|void|wipe|withdraw|write)$/i;
/** These are things as well (`postList`, `bookDetails`), so only the bare word says that something is done. */
const CHANGE_WHOLE_NAME_RE = /^(?:block|book|checkout|comment|copy|follow|join|leave|like|lock|order|pin|post|reply|reserve|share|star|start|stop|vote)$/i;

/** `task-delete`, `items/bulk_remove`: said at the end as well. */
const CHANGE_LAST_WORD_RE = /^(?:archive|cancel|del|delete|destroy|remove|revoke|unsubscribe)$/i;

/** True for the name of an operation that changes something. One address can hold several, with commas between. */
export function namesChange(raw: string): boolean {
  let name = raw.trim();
  try {
    name = decodeURIComponent(name);
  } catch {
    return true;
  }
  return name.split(",").some((one) => {
    const last = one.split(/[./:#\\]/).filter(Boolean).pop() ?? "";
    const all = last.replace(/([a-z0-9])([A-Z])/g, "$1 $2").split(/[^\p{L}\p{N}]+/u).filter(Boolean);
    const words = /^(?:batch|bulk|mass|multi|use)$/i.test(all[0] ?? "") && all.length > 1 ? all.slice(1) : all;
    if (words.length === 0) return false;
    if (CHANGE_FIRST_WORD_RE.test(words[0]!) || (words.length <= 3 && CHANGE_LAST_WORD_RE.test(words[words.length - 1]!))) return true;
    return words.length === 1 && CHANGE_WHOLE_NAME_RE.test(words[0]!);
  });
}

const OPERATION_KEY_RE = /^(?:action|op|operation|operation_?name|cmd|command|_?method|procedure|rpc|mutation|fn|func|function|fb_api_req_friendly_name)$/i;
/** Written like this, a type or an id is the name of an operation: `DELETE_TASK`, `DeleteTaskMutation`. */
const OPERATION_VALUE_RE = /^(?:[A-Z]+(?:_[A-Z]+)+|[A-Z][A-Za-z0-9]*Mutation)$/;
const CODE_NAME_RE = /^[a-z]+(?:[A-Z][a-z0-9]*)+$/;
const REMOVAL_KEY_RE = /^(?:delete|deleted|remove|removed|destroy|mutation|mutations)$/i;
const DOCUMENT_KEY_RE = /^(?:query|graphql|document|gql)$/i;
const isMutationDocument = (text: string) => /(?:^|[}\s])mutation\b\s*(?:\w+\s*)?[({@]/.test(text);

/**
 * True when the body of a request says that it changes something: a GraphQL mutation, an operation with
 * such a name, or a list of things to delete. A body too large to be looked through counts as one.
 */
export function bodyNamesChange(body: string): boolean {
  let left = 5_000;
  const says = (value: unknown, depth: number): boolean => {
    if (--left < 0 || depth > 24) return true;
    if (typeof value === "string") {
      const text = value.trim();
      if (!/^[[{]/.test(text) || text.length < 3) return false;
      try {
        return says(JSON.parse(text), depth + 1);
      } catch {
        return isMutationDocument(text);
      }
    }
    if (Array.isArray(value)) {
      // A call written as a list: its name, then what it is called with.
      const [name, given] = value as unknown[];
      if (typeof name === "string" && typeof given === "object" && given !== null && namesChange(name)) return true;
      return value.some((v) => says(v, depth + 1));
    }
    if (!value || typeof value !== "object") return false;
    const entries = Object.entries(value);
    // The text of a query says what it does. Its name alone is asked only when the text is not there.
    const document = entries.find(([k, v]) => DOCUMENT_KEY_RE.test(k) && typeof v === "string" && v.includes("{"))?.[1] as string | undefined;
    if (document !== undefined && isMutationDocument(document)) return true;
    return entries.some(([key, v]) => {
      const k = key.trim();
      if (typeof v === "string" && document === undefined && (OPERATION_KEY_RE.test(k) || OPERATION_VALUE_RE.test(v) || (k === "name" && CODE_NAME_RE.test(v))) && namesChange(v)) return true;
      if (REMOVAL_KEY_RE.test(k) && !(v === false || v === null || v === 0 || /^(?:|0|false|no|null)$/i.test(String(v)))) return true;
      return says(v, depth + 1);
    });
  };
  const text = body.trim();
  if (!text) return false;
  if (/^[[{]/.test(text)) {
    try {
      return says(JSON.parse(text), 0);
    } catch {
      // Several answers of JSON below each other, or none at all.
      return isMutationDocument(text) || text.split("\n").filter((l) => l.trim()).some((line) => {
        try {
          return says(JSON.parse(line), 0);
        } catch {
          return true;
        }
      });
    }
  }
  if (isMutationDocument(text)) return true;
  if (!/^[^=&\s]{1,200}=/.test(text)) return false;
  return says(Object.fromEntries([...new URLSearchParams(text)].map(([k, v]) => [k, v])), 0);
}

/** Whether the body of a request holds these words, each as it was typed. */
export function carriesWords(body: string, words: string): boolean {
  const text = words.trim();
  if (!text) return false;
  let plain = body;
  try {
    plain = decodeURIComponent(body.replace(/\+/g, " "));
  } catch {
    // It is not written that way.
  }
  const exact = (t: string) => new RegExp(`(?<![\\p{L}\\p{N}])${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\p{L}\\p{N}])`, "iu");
  return [text, JSON.stringify(text).slice(1, -1)].some((t) => exact(t).test(body) || exact(t).test(plain));
}

/** What a page shows. `updateList` and `setPage` fetch it anew. */
const SHOWN_WORD_RE = /^(?:content|count|data|entries|feed|filters?|fragment|grid|html|items|lists?|more|next|pages?|partial|preview|query|queries|results?|search|sort|table|tabs?|view)$/i;
/** Only these are said of what a page shows. `saveContent` and `resetData` change more than the view. */
const RENEWS_VIEW_RE = /^(?:post|set|start|submit|update)$/i;
const SEARCH_SEGMENT_RE = /^(?:search|query|queries|filters?|results)$/i;
/** By a plain request these are things to look at: `GET /api/order?page=2`. */
const THING_RE = /^(?:book|comment|copy|order|post|reply|share)$/i;

/** True when the address of a request names a change: `/tasks/7/delete`, `/api/setEmail`. */
export function addressNamesChange(rawUrl: string, method = "POST"): boolean {
  if (!URL.canParse(rawUrl) || isStateChangingGetUrl(rawUrl)) return true;
  const url = new URL(rawUrl);
  if ([...url.searchParams].some(([k, v]) => OPERATION_KEY_RE.test(k) && namesChange(v))) return true;
  const segments = url.pathname.split("/").filter((s) => s && !ID_OR_VERSION_SEGMENT_RE.test(s));
  const last = segments[segments.length - 1];
  if (last === undefined || !namesChange(last)) return false;
  // `/search/submit` sends off a search.
  if (/^submit$/i.test(last) && SEARCH_SEGMENT_RE.test(segments[segments.length - 2] ?? "")) return false;
  if (!/^(?:GET|HEAD)$/i.test(method)) return true;
  const words = last.replace(/([a-z0-9])([A-Z])/g, "$1 $2").split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const isShown = words.length > 1 && SHOWN_WORD_RE.test(words[words.length - 1]!) && RENEWS_VIEW_RE.test(words[0]!);
  return !isShown && !(words.length === 1 && THING_RE.test(words[0]!));
}

const SEARCH_CONTROL_RE =
  /search|find|filter|lookup|magnif|\bsort|name=["']?q\b|\uAC80\uC0C9|\uCC3E\uAE30|\u691C\u7D22|\u641C\u7D22|\u641C\u5C0B|\u67E5\u627E|suche|recherche|busca|pesquis|cerca|zoek|szukaj|\u043F\u043E\u0438\u0441\u043A|\u043D\u0430\u0439\u0442\u0438/i;
const CHANGE_CONTROL_RE = /save|delete|remove|clear|\badd|create|\bnew\b|edit|archive|send|submit-(?!search)|\uC800\uC7A5|\uC0AD\uC81C|\uCD94\uAC00|\uBCF4\uB0B4\uAE30/i;
/** Keys that only move around. */
const HARMLESS_KEY_RE = /^(?:Tab|Escape|Arrow(?:Up|Down|Left|Right)|Page(?:Up|Down)|Home|End)$/;

/** What a selector leaves out, and what else it would take, says nothing about the element it is meant for. */
const isSearchControl = (selector: string) => {
  const own = selector.replace(/:not\((?:[^()]|\([^()]*\))*\)/g, "");
  return !/,|:not\(|:has\(/.test(own) && SEARCH_CONTROL_RE.test(own) && !CHANGE_CONTROL_RE.test(own);
};
const doesSomething = (s: DomStep) => s.action !== "waitForSelector" && s.action !== "waitMs";

/**
 * Whether a step of a recorded recipe presses something that may do more than show a list. Opening a
 * search box and sending off a typed search do not. A button says only by its name what it does, so
 * every other one counts, and so does Enter in a field that is not called a search.
 */
export function mayPressAChange(steps: readonly DomStep[], index: number): boolean {
  const step = steps[index]!;
  if (step.action !== "click" && step.action !== "press" && step.action !== "select") return false;
  if (step.action === "press" && HARMLESS_KEY_RE.test(step.key)) return false;
  if (step.action === "select") return !isSearchControl(step.selector);
  const before = steps.slice(0, index).filter(doesSomething).pop();
  const after = steps.slice(index + 1).find(doesSomething);
  if (step.action === "press") return !(step.key === "Enter" && before?.action === "fill" && (isSearchControl(before.selector) || isSearchControl(step.selector)));
  return !(isSearchControl(step.selector) && (before?.action === "fill" || after?.action === "fill"));
}

/** Whether a step types into a search: a field with such a name, or one that a search button has opened. */
function typesASearch(steps: readonly DomStep[], index: number): boolean {
  const step = steps[index]!;
  if (step.action !== "fill") return false;
  if (isSearchControl(step.selector)) return true;
  const before = steps.slice(0, index).filter(doesSomething).pop();
  return before?.action === "click" && isSearchControl(before.selector);
}

/**
 * Whether steps can be taken once more without being asked for: they open pages and search. A field that
 * is no search can save by itself what is typed into it. One that a search button has opened is a search.
 */
export function onlyLooks(steps: readonly DomStep[]): boolean {
  return steps.every((step, index) => {
    if (step.action === "download" || mayPressAChange(steps, index)) return false;
    return step.action !== "fill" || typesASearch(steps, index);
  });
}

/** Sections that explain an action (`/help/delete-account`) instead of performing it. */
const DOCUMENTATION_SEGMENT_RE =
  /^(?:articles?|blog|docs?|documentation|faqs?|guides?|help|hc|how-to|kb|knowledge-?base|learn|legal|news|policies|tutorials?|wiki)$/i;
const STATE_CHANGING_OP_KEY_RE = /^(?:action|op|operation|do|cmd|command|task|method)$/i;

/**
 * True for GET/HEAD URLs whose path or operation parameter names a state change
 * (`/account/delete?confirm=1`, `/cart?action=remove`). Search terms and article slugs are ignored:
 * only whole path segments and explicit operation parameters count.
 */
export function isStateChangingGetUrl(
  rawUrl: string,
  queryParams?: Record<string, string>,
): boolean {
  if (
    !STATE_CHANGING_HINT_RE.test(rawUrl) &&
    !Object.values(queryParams ?? {}).some((v) => STATE_CHANGING_HINT_RE.test(String(v ?? "")))
  ) {
    return !URL.canParse(rawUrl.replace(/\{\{[^}]*\}\}/g, "x"), "https://rel.invalid");
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.replace(/\{\{[^}]*\}\}/g, "x"), "https://rel.invalid");
  } catch {
    return true;
  }
  const names = (raw: string): boolean => {
    let value = raw;
    try {
      value = decodeURIComponent(raw);
    } catch {
      return true;
    }
    const base = value
      .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
      .replace(/[-.]/g, "_")
      .replace(/_(?:php|aspx?|do|json|html?)$/i, "");
    return STATE_CHANGING_GET_SEGMENT_RE.test(base) && base.split("_").length <= 3;
  };
  // The operation is the last segment that is not an identifier: `/orders/7/cancel`, `/delete/42`.
  const segments = parsed.pathname.split("/").filter((s) => s && !ID_OR_VERSION_SEGMENT_RE.test(s));
  const last = segments[segments.length - 1];
  // A slug of several words below a documentation section is a title; a bare verb is still a verb.
  const isTitle =
    /[-_]/.test(last ?? "") && segments.slice(0, -1).some((s) => DOCUMENTATION_SEGMENT_RE.test(s));
  if (last && !isTitle && names(last)) return true;
  const pairs: Array<[string, string]> = [...parsed.searchParams.entries()];
  for (const [k, v] of Object.entries(queryParams ?? {})) pairs.push([k, String(v ?? "")]);
  return pairs.some(([k, v]) => STATE_CHANGING_OP_KEY_RE.test(k.trim()) && names(v.trim()));
}

const SIDE_EFFECT_WORDS =
  "delete|del|remove|destroy|logout|signout|cancel|checkout|purchase|pay|refund|transfer|withdraw|deposit|subscribe|unsubscribe|approve|reject|revoke|reset|password|activate|deactivate|enable|disable|confirm|cart|basket|add|insert|update|edit|modify|submit|send|upload|vote|upvote|downvote|follow|unfollow|like|unlike|invite|join|leave|oauth|authorize|login|signin|signup|register|optout|close|webhook|trigger|execute|create|save|buy|reserve|publish|archive|trash|restore|rename|clone|duplicate|grant|ban|generate|sync";
const SIDE_EFFECT_RE = new RegExp(
  `(?:^|[^a-z0-9])(?:${SIDE_EFFECT_WORDS})(?:$|[^a-z0-9])`,
  "i",
);

/** True when a text, such as an address, has a word that may name an operation. Much broader than the check above. */
export function namesSideEffect(text: string): boolean {
  // camelCase verbs ("addToCart") are split so they are matched as words.
  return SIDE_EFFECT_RE.test(text.replace(/([a-z0-9])([A-Z])/g, "$1 $2"));
}

/**
 * Conservative replay safety check for automated execution, compiler live verification,
 * LLM synthesis retries, and canary drift sweeps.
 * - GET / HEAD / OPTIONS are replay-safe.
 * - PUT / PATCH / DELETE are NEVER replay-safe.
 * - POST is replay-safe ONLY when explicitly proven/marked read-only AND neither URL nor body
 *   exhibits mutating semantics (e.g. GraphQL mutations, checkout/create/update/delete paths).
 */
export function isReplaySafeHttpRequest(opts: {
  method?: string;
  actionKind?: "read" | "write";
  urlTemplate?: string;
  queryParams?: Record<string, string>;
  bodyTemplate?: string;
  /** Explicitly attested read-only search/query POST (e.g. curated read blueprint or verified search form). */
  attestedReadOnlyPost?: boolean;
}): boolean {
  const method = (opts.method ?? "GET").toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return true;
  }
  if (method !== "POST") {
    return false;
  }
  if (opts.actionKind === "write") {
    return false;
  }

  const isMutatingVerb = (val: string): boolean => {
    const trimmed = val.trim();
    return Boolean(trimmed) && (MUTATING_ENDPOINT_RE.test(trimmed) || COMPOUND_MUTATING_VERB_RE.test(trimmed));
  };
  const FORM_OP_KEY_RE =
    /^(?:action|op|operation|operationName|cmd|command|method|task|mutation|intent|type|mode)$/i;
  const FORM_MUTATING_KEY_RE =
    /^(?:delete|remove|transfer|charge|refund|checkout|cancel|password|card_?number|mutation)$/i;

  const isMutatingKvPair = (rawKey: string, rawVal: string): boolean => {
    const cleanKey = rawKey.trim();
    const cleanVal = rawVal.trim();
    if (FORM_MUTATING_KEY_RE.test(cleanKey)) return true;
    if (FORM_OP_KEY_RE.test(cleanKey) && cleanVal && isMutatingVerb(cleanVal)) return true;
    if (/^(?:query|graphql)$/i.test(cleanKey) && GRAPHQL_MUTATION_RE.test(cleanVal)) return true;
    return false;
  };

  let parsedUrlObj: URL | null = null;
  const urlPart = (() => {
    if (!opts.urlTemplate) return "";
    const substituted = opts.urlTemplate.replace(/\{\{[^}]+\}\}/g, "x");
    try {
      parsedUrlObj = new URL(substituted);
      return `${parsedUrlObj.pathname}${parsedUrlObj.search}`;
    } catch {
      try {
        parsedUrlObj = new URL(substituted, "https://rel.invalid");
        return `${parsedUrlObj.pathname}${parsedUrlObj.search}`;
      } catch {
        return opts.urlTemplate;
      }
    }
  })();

  if (opts.urlTemplate && !parsedUrlObj) {
    return false;
  }

  const rawPathname = parsedUrlObj ? (parsedUrlObj as URL).pathname : urlPart.split("?")[0];

  // Reject obvious mutating endpoints unconditionally on pathname (independent of query `?`) AND full urlPart.
  // Fail CLOSED if a POST pathname contains malformed percent-escapes (e.g. `/search/%FF/%64elete?q=a`, `/search/%25252525ZZ?q=a`)
  // or excessive multi-layer percent-encoding (>4 passes) so an invalid prefix can NEVER mask a mutating suffix!
  if (
    (rawPathname && (MUTATING_ENDPOINT_RE.test(rawPathname) || COMPOUND_MUTATING_VERB_RE.test(rawPathname))) ||
    (urlPart && (MUTATING_ENDPOINT_RE.test(urlPart) || COMPOUND_MUTATING_VERB_RE.test(urlPart)))
  ) {
    return false;
  }
  if (rawPathname && rawPathname.includes("%")) {
    let curPath = rawPathname;
    let decodePasses = 0;
    while (decodePasses < 4 && curPath.includes("%")) {
      let nextPath: string;
      try {
        nextPath = decodeURIComponent(curPath);
      } catch {
        // Malformed percent-escape in POST pathname (e.g. %FF, %ZZ, %E9) -> fail closed (not replay-safe read)
        return false;
      }
      decodePasses++;
      if (MUTATING_ENDPOINT_RE.test(nextPath) || COMPOUND_MUTATING_VERB_RE.test(nextPath)) {
        return false;
      }
      if (nextPath === curPath) break;
      curPath = nextPath;
    }
    if (curPath.includes("%")) {
      // Any remaining `%` after 4 decode passes (whether valid hex or malformed `%ZZ`) fails closed
      return false;
    }
  }

  // Inspect ALL URL query parameters (both embedded in urlTemplate and separate queryParams) AND form bodies
  // under ONE uniform 4-pass percent-decoding budget so pathname, raw query, queryParams, and form bodies
  // apply identical fail-closed decoding limits!
  const MAX_DECODE_PASSES = 4;
  const checkQueryKv = (qk: string, qv: string, formPlus = false): boolean => {
    let curK = formPlus ? qk.replace(/\+/g, " ") : qk;
    let curV = formPlus ? qv.replace(/\+/g, " ") : qv;
    if (isMutatingKvPair(curK, curV)) return false;
    let passes = 0;
    while (passes < MAX_DECODE_PASSES && (curK.includes("%") || curV.includes("%"))) {
      let nextK = curK;
      let nextV = curV;
      try {
        if (curK.includes("%")) nextK = decodeURIComponent(curK);
        if (curV.includes("%")) nextV = decodeURIComponent(curV);
      } catch {
        return false;
      }
      passes++;
      if (isMutatingKvPair(nextK, nextV)) return false;
      if (nextK === curK && nextV === curV) break;
      curK = nextK;
      curV = nextV;
    }
    if (curK.includes("%") || curV.includes("%")) return false;
    return true;
  };
  if (parsedUrlObj) {
    // Strictly inspect raw query pairs with the exact same 4-pass budget (form `+` -> space before decode)
    const rawSearch = (parsedUrlObj as URL).search.startsWith("?")
      ? (parsedUrlObj as URL).search.slice(1)
      : "";
    if (rawSearch) {
      for (const rawPair of rawSearch.split("&")) {
        if (!rawPair) continue;
        const eqIdx = rawPair.indexOf("=");
        const rawK = eqIdx >= 0 ? rawPair.slice(0, eqIdx) : rawPair;
        const rawV = eqIdx >= 0 ? rawPair.slice(eqIdx + 1) : "";
        if (!checkQueryKv(rawK, rawV, true)) return false;
      }
    }
  }
  if (opts.queryParams) {
    for (const [qk, qv] of Object.entries(opts.queryParams)) {
      if (!checkQueryKv(qk, String(qv ?? ""), false)) return false;
    }
  }

  // Inspect GraphQL / JSON body for mutation markers (handle unquoted {{param}} templates before JSON.parse!)
  const body = opts.bodyTemplate ?? "";
  if (body) {
    try {
      const parseableBody = body
        .replace(/\{\{json:[^}]+\}\}/g, "0")
        .replace(/([:,\[]\s*)\{\{[^}]+\}\}(\s*[,}\]])/g, "$10$2");
      const parsed = JSON.parse(parseableBody) as unknown;
      // Inspect ALL top-level & nested JSON keys/action/query fields with fail-closed depth & node budgets
      // Never silently truncate at depth 4 or array index 20: fail closed (return true) if limits are exceeded!
      const MUTATING_JSON_KEY_RE =
        /^(?:create|add|insert|update|edit|modify|delete|remove|destroy|transfer|charge|refund|checkout|order|purchase|payment|cardNumber|cvv|cvc|password|passwd|mutate|mutation|commit|cancel|withdraw|deposit|approve|reject|revoke|submit|publish|unsubscribe|write|upsert|patch|put)$/i;
      const MUTATING_ACTION_KEY_RE = /^(?:action|op|operation|operationName|command|cmd|intent|method|type|mode|task)$/i;
      const MAX_JSON_INSPECT_DEPTH = 24;
      const MAX_JSON_INSPECT_NODES = 5_000;
      let visitedJsonNodes = 0;
      const hasMutatingJsonMarker = (node: unknown, depth = 0): boolean => {
        visitedJsonNodes++;
        if (visitedJsonNodes > MAX_JSON_INSPECT_NODES) return true; // Fail CLOSED on oversized JSON payloads (containers + scalars)
        if (!node || typeof node !== "object") return false;
        if (depth > MAX_JSON_INSPECT_DEPTH) return true; // Fail CLOSED on excessive JSON nesting depth
        if (Array.isArray(node)) {
          for (let idx = 0; idx < node.length; idx++) {
            if (hasMutatingJsonMarker(node[idx], depth + 1)) return true;
          }
          return false;
        }
        for (const [rawK, v] of Object.entries(node as Record<string, unknown>)) {
          visitedJsonNodes++;
          if (visitedJsonNodes > MAX_JSON_INSPECT_NODES) return true;
          const k = rawK.trim();
          if (MUTATING_JSON_KEY_RE.test(k) || COMPOUND_MUTATING_VERB_RE.test(k)) return true;
          if (
            MUTATING_ACTION_KEY_RE.test(k) &&
            typeof v === "string" &&
            isMutatingVerb(v)
          ) {
            return true;
          }
          if (
            /^(?:query|graphql)$/i.test(k) &&
            typeof v === "string" &&
            GRAPHQL_MUTATION_RE.test(v)
          ) {
            return true;
          }
          if (hasMutatingJsonMarker(v, depth + 1)) {
            return true;
          }
        }
        return false;
      };
      if (hasMutatingJsonMarker(parsed)) {
        return false;
      }

      // Batched GraphQL / JSON array body: EVERY item must be a verified read-only GraphQL query
      if (Array.isArray(parsed)) {
        if (parsed.length === 0) return false;
        let allReadGql = true;
        for (const el of parsed) {
          if (!el || typeof el !== "object" || Array.isArray(el)) {
            allReadGql = false;
            break;
          }
          const rec = el as Record<string, unknown>;
          if (typeof rec.operationName === "string" && isMutatingVerb(rec.operationName)) {
            return false;
          }
          if (typeof rec.query === "string") {
            const trimmedGql = rec.query.trim();
            if (GRAPHQL_MUTATION_RE.test(trimmedGql)) return false;
            if (!(GRAPHQL_QUERY_RE.test(trimmedGql) || trimmedGql.startsWith("{"))) {
              allReadGql = false;
            }
          } else {
            allReadGql = false;
          }
        }
        if (allReadGql && opts.actionKind === "read") {
          return true;
        }
        return false;
      }

      if (parsed && typeof parsed === "object") {
        const obj = parsed as Record<string, unknown>;
        if (typeof obj.operationName === "string" && isMutatingVerb(obj.operationName)) {
          return false;
        }
        if (typeof obj.query === "string") {
          const trimmedGql = obj.query.trim();
          if (GRAPHQL_MUTATION_RE.test(trimmedGql)) return false;
          if (
            opts.actionKind === "read" &&
            (GRAPHQL_QUERY_RE.test(trimmedGql) || trimmedGql.startsWith("{"))
          ) {
            return true;
          }
        }
      }
    } catch {
      // Non-JSON (e.g. form-urlencoded or raw GraphQL) body:
      // 1) Fail CLOSED on malformed JSON-like bodies (starting with `{` or `[`) so trailing commas or syntax
      //    errors can NEVER smuggle mutating JSON past inspection!
      // 2) Reject raw GraphQL mutations and strictly inspect form-urlencoded pairs (including multi-layer
      // percent encoding & malformed `%FF`/`%ZZ`).
      const trimmedBody = body.trim();
      if (trimmedBody.startsWith("{") || trimmedBody.startsWith("[")) {
        return false;
      }
      if (GRAPHQL_MUTATION_RE.test(body)) {
        return false;
      }
      for (const rawPair of body.split("&")) {
        if (!rawPair) continue;
        const eqIdx = rawPair.indexOf("=");
        const rawK = eqIdx >= 0 ? rawPair.slice(0, eqIdx) : rawPair;
        const rawV = eqIdx >= 0 ? rawPair.slice(eqIdx + 1) : "";
        if (!checkQueryKv(rawK, rawV, true)) {
          return false;
        }
      }
    }
  }

  if (opts.attestedReadOnlyPost) {
    return true;
  }

  // Only allow POST auto-replay when explicitly declared read AND URL pathname looks like a read/query/search endpoint
  const readCheckPath = parsedUrlObj ? (parsedUrlObj as URL).pathname : urlPart.split("?")[0];
  if (
    opts.actionKind === "read" &&
    readCheckPath &&
    isReadOperationPath(readCheckPath, {
      bodyTemplate: opts.bodyTemplate,
      queryParams: opts.queryParams,
    })
  ) {
    return true;
  }

  return false;
}

function substituteParamsForSafetyCheck(
  template: string | undefined,
  params?: Record<string, unknown>,
  mode: "url" | "json" | "form" = "url",
): string | undefined {
  if (!template || !params) return template;
  return template.replace(/\{\{\s*(json:)?([a-zA-Z0-9_]+)\s*\}\}/g, (full, isJson, key: string) => {
    if (!(key in params) || params[key] === undefined) return full;
    const raw = params[key];
    if (isJson) {
      const js = JSON.stringify(raw ?? "");
      return mode === "url" ? encodeURIComponent(js) : js;
    }
    const str = String(raw);
    if (mode === "form") return encodeURIComponent(str);
    if (mode === "json") {
      // Escape string safely if embedded inside JSON quotes
      return JSON.stringify(str).slice(1, -1);
    }
    return encodeURIComponent(str);
  });
}

/**
 * Unified classification of whether a Blueprint (optionally with runtime params materialized)
 * performs or may perform remote state mutation.
 * Used consistently across runner, MCP, CLI, snapshot, Studio, compiler, and drift worker.
 */
export function isEffectiveWriteBlueprint(
  bp: Blueprint,
  renderedParams?: Record<string, unknown>,
): boolean {
  if (bp.actionKind === "write") return true;
  // Materialize blueprint defaults (for both undefined and "") so Hosted MCP, fanout, and runner
  // agree on effective write classification even when caller omits defaulted params.
  const mergedParams: Record<string, unknown> = { ...(renderedParams ?? {}) };
  for (const [k, def] of Object.entries(bp.inputs ?? {})) {
    if ((mergedParams[k] === undefined || mergedParams[k] === "") && def.default !== undefined) {
      mergedParams[k] = def.default;
    }
  }
  const hasEffectiveParams = Object.keys(mergedParams).length > 0;
  const effectiveForSub = hasEffectiveParams ? mergedParams : undefined;
  const renderQueryMap = (
    qp?: Record<string, string>,
  ): Record<string, string> | undefined => {
    if (!qp) return undefined;
    const out: Record<string, string> = {};
    for (const [qk, qv] of Object.entries(qp)) {
      out[qk] = substituteParamsForSafetyCheck(qv, effectiveForSub, "url") ?? qv;
    }
    return out;
  };
  const t1 = bp.tier1_http;
  if (t1) {
    const m = (t1.method ?? "GET").toUpperCase();
    if (m === "PUT" || m === "PATCH" || m === "DELETE") return true;
    if (m === "GET" && t1.urlTemplate) {
      const getUrl = substituteParamsForSafetyCheck(t1.urlTemplate, effectiveForSub, "url");
      if (getUrl && isStateChangingGetUrl(getUrl, renderQueryMap(t1.queryParams))) return true;
    }
    if (
      t1.preFlight?.some((pf) => {
        const pm = (pf.method ?? "GET").toUpperCase();
        if (pm === "GET") {
          const pfGetUrl = substituteParamsForSafetyCheck(pf.urlTemplate, effectiveForSub, "url");
          return Boolean(pfGetUrl && isStateChangingGetUrl(pfGetUrl, renderQueryMap(pf.queryParams)));
        }
        const pfCt = (pf.headers?.["content-type"] ?? pf.headers?.["Content-Type"] ?? "").toLowerCase();
        const pfBodyMode = pfCt.includes("form-urlencoded")
          ? "form"
          : pf.bodyTemplate?.trim().startsWith("{") || pf.bodyTemplate?.trim().startsWith("[")
            ? "json"
            : "form";
        const pfUrl = substituteParamsForSafetyCheck(pf.urlTemplate, effectiveForSub, "url");
        const pfQuery = renderQueryMap(pf.queryParams);
        const pfBody = substituteParamsForSafetyCheck(pf.bodyTemplate, effectiveForSub, pfBodyMode);
        return !isReplaySafeHttpRequest({
          method: pm,
          actionKind: bp.actionKind,
          urlTemplate: pfUrl,
          queryParams: pfQuery,
          bodyTemplate: pfBody,
        });
      })
    ) {
      return true;
    }
    if (m === "POST") {
      const ct = (t1.headers?.["content-type"] ?? t1.headers?.["Content-Type"] ?? "").toLowerCase();
      const bodyMode = ct.includes("form-urlencoded")
        ? "form"
        : t1.bodyTemplate?.trim().startsWith("{") || t1.bodyTemplate?.trim().startsWith("[")
          ? "json"
          : "form";
      const renderedUrl = substituteParamsForSafetyCheck(t1.urlTemplate, effectiveForSub, "url");
      const renderedQuery = renderQueryMap(t1.queryParams);
      const renderedBody = substituteParamsForSafetyCheck(t1.bodyTemplate, effectiveForSub, bodyMode);
      if (
        !isReplaySafeHttpRequest({
          method: m,
          actionKind: bp.actionKind,
          urlTemplate: renderedUrl,
          queryParams: renderedQuery,
          bodyTemplate: renderedBody,
        })
      ) {
        return true;
      }
    }
  }
  // A recipe that navigates straight to a state-changing URL is a write whatever its label says.
  // Click/fill recipes labelled "read" are held to that label at the network layer instead: the
  // browser runner aborts any state-changing request they trigger.
  return Boolean(
    bp.tier2_dom?.steps?.some((step) => {
      if (step.action !== "goto") return false;
      const stepUrl = substituteParamsForSafetyCheck(step.urlTemplate, effectiveForSub, "url");
      return Boolean(stepUrl && isStateChangingGetUrl(stepUrl));
    }),
  );
}

/**
 * Monotonic visibility transition: once either the previous blueprint or the newly compiled
 * blueprint is classified `private`, the merged/healed blueprint MUST remain `private`.
 */
export function resolveMonotonicVisibility(
  existing?: "public" | "private",
  candidate?: "public" | "private",
): "public" | "private" {
  if (existing === "private" || candidate === "private") {
    return "private";
  }
  return "public";
}

const PAYMENT_FIELD_KEY_RE =
  /(?:^|_)(?:card_?num(?:ber)?|cc_?num(?:ber)?|credit_?card|debit_?card|pan|cvv2?|cvc2?|csc|cid|security_?code|card_?security_?code|card_?exp(?:iry|iration)?|exp_?(?:month|year|date)|expiry(?:_?(?:month|year|date))?|expiration(?:_?date)?|routing_?num(?:ber)?|bank_?account|iban|ssn|tax_?id)(?:$|_)/i;

const PAYMENT_PARENT_CONTAINER_RE =
  /^(?:payment|card|credit_?card|debit_?card|billing_?card|payment_?method|payment_?details|card_?details)$/i;

const PAYMENT_SELECTOR_RE =
  /(?:card[-_ ]?number|cc[-_ ]?num|cvv2?|cvc2?|csc|card[-_ ]?security[-_ ]?code|security[-_ ]?code|credit[-_ ]?card|debit[-_ ]?card|stripe[-_ ]?card|braintree|pay[-_ ]?now|place[-_ ]?order|complete[-_ ]?purchase|complete[-_ ]?payment|confirm[-_ ]?payment|submit[-_ ]?payment|authorize[-_ ]?payment|checkout[-_ ]?pay)/i;

function decodeMulti(raw: string, maxPasses = 3): string {
  let cur = raw;
  for (let i = 0; i < maxPasses && cur.includes("%"); i++) {
    try {
      const next = decodeURIComponent(cur);
      if (next === cur) break;
      cur = next;
    } catch {
      break;
    }
  }
  return cur;
}

export function isZeroPciFieldKey(rawKey: string): boolean {
  const decoded = decodeMulti(rawKey, 2);
  const normalized = decoded
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^a-zA-Z0-9]+/g, "_")
    .replace(/^_+|(?<!_)_+$/g, "")
    .toLowerCase();
  if (!normalized) return false;
  return PAYMENT_FIELD_KEY_RE.test(normalized);
}

function inspectZeroPciValue(
  value: unknown,
  depth: number,
  inheritedPaymentKey: string | undefined,
  fieldLabel: string,
  inPaymentContainer = false,
): void {
  if (value === null || value === undefined) return;
  if (typeof value === "string") {
    const decoded = decodeMulti(value, 3);
    if (isLikelyPaymentCard(value) || (decoded !== value && isLikelyPaymentCard(decoded))) {
      throw new Error(
        `ZERO_PCI_BLOCKED: Payment card number detected in parameter "${fieldLabel}". Webrail never transmits raw payment card data; use checkout handoff instead.`,
      );
    }
    if ((inheritedPaymentKey || inPaymentContainer) && /\d{3,}/.test(decoded)) {
      throw new Error(
        `ZERO_PCI_BLOCKED: Payment credential field "${inheritedPaymentKey ?? fieldLabel}" is blocked by Webrail Zero-PCI policy.`,
      );
    }
    const trimmed = decoded.trim();
    // Recursively inspect embedded/stringified JSON payloads (e.g. payload={"payment":{"cvv":"781"}})
    if (
      (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))
    ) {
      if (depth > 20) {
        throw new Error(
          "ZERO_PCI_BLOCKED: Payload nesting depth exceeds maximum Zero-PCI inspection depth.",
        );
      }
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (parsed && typeof parsed === "object") {
          inspectZeroPciValue(parsed, depth + 1, inheritedPaymentKey, fieldLabel, inPaymentContainer);
        }
      } catch (err) {
        if (err instanceof Error && err.message.includes("ZERO_PCI_BLOCKED")) throw err;
      }
    } else if (
      depth < 6 &&
      trimmed.length < 4096 &&
      (trimmed.startsWith("/") || trimmed.startsWith("?") || trimmed.startsWith("#") || /^https?:\/\//i.test(trimmed))
    ) {
      // Bounded recursive inspection of nested absolute/relative URL values (e.g. next=/cvv/781)
      try {
        const nestedUrl = new URL(trimmed, "https://placeholder.local");
        const segs = nestedUrl.pathname.split("/");
        for (let i = 0; i < segs.length; i++) {
          const rawSeg = segs[i] ?? "";
          if (!rawSeg) continue;
          const decodedSeg = decodeMulti(rawSeg, 3);
          const prevSeg = i > 0 ? decodeMulti(segs[i - 1] ?? "", 2) : "";
          const inheritedFromPrev = isZeroPciFieldKey(prevSeg) ? prevSeg : undefined;
          inspectZeroPciValue(decodedSeg, depth + 1, inheritedFromPrev, prevSeg || "path_segment", false);
        }
        for (const [qk, qv] of nestedUrl.searchParams.entries()) {
          const keyIsPci = isZeroPciFieldKey(qk);
          const inPay = PAYMENT_PARENT_CONTAINER_RE.test(qk.trim());
          inspectZeroPciValue(qv, depth + 1, keyIsPci ? qk : undefined, qk, inPay);
        }
        if (nestedUrl.hash && nestedUrl.hash.length > 1) {
          inspectZeroPciValue(nestedUrl.hash.slice(1), depth + 1, undefined, "url_fragment", false);
        }
      } catch (err) {
        if (err instanceof Error && err.message.includes("ZERO_PCI_BLOCKED")) throw err;
      }
    } else if (trimmed.includes("=") && !trimmed.includes("\n") && trimmed.length < 8192) {
      // Inspect nested form-urlencoded key=value strings (only when decomposing into smaller entries)
      if (depth <= 20) {
        try {
          const sp = new URLSearchParams(trimmed);
          for (const [sk, sv] of sp.entries()) {
            if (!sk || (sk === trimmed && !sv) || sv === value) continue;
            const nextKey = isZeroPciFieldKey(sk) ? sk : inheritedPaymentKey;
            const nextInPay = inPaymentContainer || PAYMENT_PARENT_CONTAINER_RE.test(sk.trim());
            inspectZeroPciValue(sv, depth + 1, nextKey, sk, nextInPay);
          }
        } catch (err) {
          if (err instanceof Error && err.message.includes("ZERO_PCI_BLOCKED")) throw err;
        }
      }
    }
    return;
  }
  if (typeof value === "number") {
    if (isLikelyPaymentCard(String(value))) {
      throw new Error(
        `ZERO_PCI_BLOCKED: Payment card number detected in numeric parameter "${fieldLabel}".`,
      );
    }
    if (inheritedPaymentKey || inPaymentContainer) {
      throw new Error(
        `ZERO_PCI_BLOCKED: Payment credential field "${inheritedPaymentKey ?? fieldLabel}" is blocked by Webrail Zero-PCI policy.`,
      );
    }
    return;
  }
  // Unified container depth accounting for BOTH arrays and objects (depth 0 = root; > 20 fails closed!)
  if (typeof value === "object") {
    if (depth > 20) {
      throw new Error(
        "ZERO_PCI_BLOCKED: Payload nesting depth exceeds maximum Zero-PCI inspection depth.",
      );
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        inspectZeroPciValue(item, depth + 1, inheritedPaymentKey, fieldLabel, inPaymentContainer);
      }
      return;
    }
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const effectivePaymentKey = isZeroPciFieldKey(k) ? k : inheritedPaymentKey;
      const nextInPay = inPaymentContainer || PAYMENT_PARENT_CONTAINER_RE.test(k.trim());
      inspectZeroPciValue(v, depth + 1, effectivePaymentKey, k, nextInPay);
    }
  }
}

/**
 * Enforces Zero-PCI across ALL runtime parameter maps (HTTP, DOM, CDP, Self-Heal)
 * so payment card numbers (PAN) and CVV/payment fields cannot be sent through any execution path.
 */
export function assertZeroPciParams(
  params?: Record<string, unknown>,
  depth = 0,
  inheritedPaymentKey?: string,
): void {
  if (!params) return;
  inspectZeroPciValue(params, depth, inheritedPaymentKey, "root", false);
}

/**
 * Enforces Zero-PCI on the FINAL rendered HTTP request (URL path segments, query params,
 * fragment, JSON/form/embedded-JSON body, and headers) across BOTH preFlight and primary steps.
 */
export function assertZeroPciRenderedRequest(
  url: string,
  body?: string,
  headers?: Record<string, string>,
): void {
  const decodedFullUrl = decodeMulti(url, 3);
  if (isLikelyPaymentCard(url) || (decodedFullUrl !== url && isLikelyPaymentCard(decodedFullUrl))) {
    throw new Error(
      "ZERO_PCI_BLOCKED: Refused to transmit a rendered HTTP URL containing a payment card number.",
    );
  }
  try {
    const parsedUrl = new URL(url, "https://placeholder.local");
    // Inspect EVERY decoded path segment individually (catches /cvv/781, /:port/4111..., percent-encoded PANs, and embedded JSON!)
    const segments = parsedUrl.pathname.split("/");
    for (let i = 0; i < segments.length; i++) {
      const rawSeg = segments[i] ?? "";
      if (!rawSeg) continue;
      const decodedSeg = decodeMulti(rawSeg, 3);
      const prevSeg = i > 0 ? decodeMulti(segments[i - 1] ?? "", 2) : "";
      const inheritedFromPrev = isZeroPciFieldKey(prevSeg) ? prevSeg : undefined;
      inspectZeroPciValue(decodedSeg, 0, inheritedFromPrev, prevSeg || "path_segment", false);
    }
    // Inspect EVERY query entry individually so duplicate keys & encoded JSON payloads cannot bypass Zero-PCI
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      const keyIsPci = isZeroPciFieldKey(k);
      const inPay = PAYMENT_PARENT_CONTAINER_RE.test(k.trim());
      inspectZeroPciValue(v, 0, keyIsPci ? k : undefined, k, inPay);
    }
    // Inspect URL fragment (#...) if present
    if (parsedUrl.hash && parsedUrl.hash.length > 1) {
      inspectZeroPciValue(parsedUrl.hash.slice(1), 0, undefined, "url_fragment", false);
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes("ZERO_PCI_BLOCKED")) throw err;
  }
  if (headers) {
    for (const [k, v] of Object.entries(headers)) {
      const keyIsPci = isZeroPciFieldKey(k);
      inspectZeroPciValue(v, 0, keyIsPci ? k : undefined, k, false);
    }
  }
  if (body) {
    const decodedBody = decodeMulti(body, 2);
    if (isLikelyPaymentCard(body) || (decodedBody !== body && isLikelyPaymentCard(decodedBody))) {
      throw new Error(
        "ZERO_PCI_BLOCKED: Refused to transmit a rendered HTTP request body containing a payment card number.",
      );
    }
    const trimmed = body.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (parsed && typeof parsed === "object") {
          inspectZeroPciValue(parsed, 0, undefined, "body", false);
        }
      } catch (err) {
        if (err instanceof Error && err.message.includes("ZERO_PCI_BLOCKED")) throw err;
      }
    } else if (trimmed.includes("=")) {
      try {
        const sp = new URLSearchParams(trimmed);
        // Inspect EVERY form entry individually (including duplicate keys & embedded JSON!)
        for (const [k, v] of sp.entries()) {
          const keyIsPci = isZeroPciFieldKey(k);
          const inPay = PAYMENT_PARENT_CONTAINER_RE.test(k.trim());
          inspectZeroPciValue(v, 0, keyIsPci ? k : undefined, k, inPay);
        }
      } catch (err) {
        if (err instanceof Error && err.message.includes("ZERO_PCI_BLOCKED")) throw err;
      }
    }
  }
}

/**
 * Enforces Zero-PCI on a DOM step's selector and rendered value before Playwright executes it.
 */
export function assertZeroPciDomStep(
  step: DomStep,
  renderedValue?: string,
): void {
  if (renderedValue) {
    if (isLikelyPaymentCard(renderedValue)) {
      throw new Error(
        "ZERO_PCI_BLOCKED: Refused to enter payment card number into DOM input.",
      );
    }
    inspectZeroPciValue(renderedValue, 0, undefined, "dom_step_value", false);
  }
  if (
    (step.action === "fill" ||
      step.action === "select" ||
      step.action === "click" ||
      step.action === "press") &&
    "selector" in step &&
    PAYMENT_SELECTOR_RE.test(step.selector)
  ) {
    throw new Error(
      `ZERO_PCI_BLOCKED: Refused to interact with payment/checkout DOM selector "${step.selector}". Hand off to a human for payment confirmation.`,
    );
  }
}
