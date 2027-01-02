import { z } from "zod";

export const FORBIDDEN_HEADERS = new Set([
  "cookie",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
]);

interface RegexUnit {
  /** One-character matchers this unit can consume. */
  chars: RegExp[];
  /** True when a match may skip this unit. */
  optional: boolean;
}

const REGEX_TOKEN_RE =
  /\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|c[A-Za-z]|[^])|\[(?:\\[^]|[^\]\\])*\]|\(\?(?:[:=!]|<[A-Za-z_$][\w$]*>)|\{\d+(?:,\d*)?\}|[^]/g;

// ASCII plus one representative of each non-ASCII class that `\s`, `.`, `\W` and negated sets distinguish.
const REGEX_SAMPLE_CHARS = [
  ...Array.from({ length: 128 }, (_, i) => String.fromCharCode(i)),
  "\u00a0", "\u00e9", "\u2028", "\u3000", "\u65e5", "\ufeff",
];

const MAX_REGEX_BRANCHES = 256;
/** Backtracking steps one match may spend: tens of milliseconds for the slowest accepted pattern. */
const REGEX_STEP_BUDGET = 2 ** 23;

/**
 * Worst-case cost of a pattern, or null when it can exceed quadratic time.
 *
 * Two unbounded repeats are cubic when both can claim the same run of text (`\w+a\w+b`), so a second
 * one is allowed only if it cannot consume what the first does, if something mandatory between them
 * cannot, or if nothing after it can fail. `linear` means every unbounded repeat also follows a
 * mandatory character it cannot consume, so no two start positions rescan the same run.
 */
function analyzeRegexCost(pattern: string): { linear: boolean; branches: number } | null {
  const alphabet = [...new Set([...REGEX_SAMPLE_CHARS, ...pattern.split("")])];
  const disjoint = (a: RegexUnit, b: RegexUnit) =>
    !alphabet.some((ch) => a.chars.some((re) => re.test(ch)) && b.chars.some((re) => re.test(ch)));

  const units: RegexUnit[] = [];
  const repeats: Array<{ unit: RegexUnit; separated: boolean; shielded: boolean }> = [];
  const groups = [{ from: 0, alternatives: 1, lookahead: false }];
  const skipFrom = (index: number) => {
    for (const unit of units.slice(index)) unit.optional = true;
  };
  let target = 0;
  let quantified = false;
  let anchored = false;
  let hasLookahead = false;
  let lastAssertion = -1;
  let branches = 1;

  for (const [token] of pattern.matchAll(REGEX_TOKEN_RE)) {
    const bounds = /^\{(\d+)(,?)(\d*)\}$/.exec(token);
    if (bounds || token === "*" || token === "+" || token === "?") {
      if (token === "?" && quantified) continue; // lazy modifier
      quantified = true;
      const low = bounds ? Number(bounds[1]) : token === "+" ? 1 : 0;
      const high = bounds ? (bounds[3] ? Number(bounds[3]) : bounds[2] ? Infinity : low) : token === "?" ? 1 : Infinity;
      if (low === 0) skipFrom(target);
      if (high !== Infinity) {
        branches *= high - low + 1;
        continue;
      }
      const unit = { chars: units.slice(target).flatMap((u) => u.chars), optional: low === 0 };
      units.splice(target, units.length, unit);
      const prev = repeats.at(-1)?.unit;
      const before = units.slice(0, target);
      repeats.push({
        unit,
        separated:
          !prev ||
          disjoint(prev, unit) ||
          before.slice(before.indexOf(prev) + 1).some((u) => !u.optional && disjoint(prev, u)),
        shielded: anchored || before.some((u) => !u.optional && disjoint(u, unit)),
      });
      continue;
    }
    quantified = false;
    const group = groups[groups.length - 1]!;
    if (token.startsWith("(")) {
      const lookahead = token === "(?=" || token === "(?!";
      if (lookahead) hasLookahead = true;
      groups.push({ from: units.length, alternatives: 1, lookahead });
    } else if (token === ")") {
      if (groups.length === 1) return null;
      groups.pop();
      if (group.alternatives > 1 || group.lookahead) skipFrom(group.from);
      branches *= group.alternatives;
      target = group.from;
    } else if (token === "|") {
      // Units of one alternative are never on the path of the next.
      group.alternatives++;
      skipFrom(group.from);
      if (groups.length === 1) anchored = false;
    } else if (token === "^") {
      if (units.length === 0 && groups.length === 1 && group.alternatives === 1) anchored = true;
      lastAssertion = units.length;
    } else if (token === "$" || token === "\\b" || token === "\\B") {
      lastAssertion = units.length;
    } else {
      target = units.length;
      // Numeric and property escapes are not decoded here, so treat them as able to match anything.
      const opaque = /\\[uxcpPk0-9]/.test(token);
      units.push({ chars: [opaque ? /[^]/ : new RegExp(`^(?:${token})$`)], optional: false });
    }
  }
  branches *= groups[0]!.alternatives;
  if (branches > MAX_REGEX_BRANCHES || (hasLookahead && repeats.length > 1)) return null;

  const last = repeats.at(-1);
  const lastIdx = last ? units.indexOf(last.unit) : -1;
  const cannotFail = (r: (typeof repeats)[number]) =>
    r === last && lastAssertion <= lastIdx && units.slice(lastIdx + 1).every((u) => u.optional);
  if (!repeats.every((r) => r.separated || cannotFail(r))) return null;
  return {
    linear: repeats.length === 0 || (!hasLookahead && repeats.every((r) => r.shielded || cannotFail(r))),
    branches,
  };
}

/**
 * Static ReDoS safety guard for untrusted declarative blueprint regexes:
 * Rejects patterns >120 chars, nested quantifiers (`(a+)+`), adjacent quantifiers (`a+b*`),
 * a second unbounded quantifier that can overlap the first (`\w+a\w+b`), alternations or optionals
 * under quantifiers (`(a|aa)+`, `(a?a)+`), backreferences (`\1`), lookbehinds, and huge `{m,n}`.
 * An accepted pattern is at most quadratic, so run it through `matchSafeRegex` to bound the input.
 */
export function isSafeRegex(pattern: string): boolean {
  if (typeof pattern !== "string" || pattern.length === 0 || pattern.length > 120) {
    return false;
  }
  // Reject backreferences and lookbehinds
  if (/\\[1-9k]|\(\?<[=!]/.test(pattern)) return false;
  // Reject huge explicit repetition bounds like {25} or {1,100}
  const braceMatches = pattern.matchAll(/\{(\d+)(?:,(\d*))?\}/g);
  for (const m of braceMatches) {
    const low = Number(m[1]);
    const high = m[2] ? Number(m[2]) : low;
    if (low > 12 || high > 12) return false;
  }
  // Reject nested quantifiers AND cap total quantifiers (*, +, {m,n}) to <= 2 and optional (?) to <= 3
  let depth = 0;
  let totalQuantifiers = 0;
  let optionalCount = 0;
  let dotWildcardCount = 0;
  const groupHasQuantifier: boolean[] = [];
  let inCharClass = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "[" && !inCharClass) {
      inCharClass = true;
      continue;
    }
    if (ch === "]" && inCharClass) {
      inCharClass = false;
      continue;
    }
    if (inCharClass) continue;
    if (ch === "." && (pattern[i + 1] === "*" || pattern[i + 1] === "+")) {
      dotWildcardCount++;
      if (dotWildcardCount > 1) return false; // Blocks .*.* polynomial backtracking
    }
    if (ch === "(") {
      depth++;
      if (depth > 3) return false;
      groupHasQuantifier.push(false);
      continue;
    }
    if (ch === ")") {
      const hadQuant = groupHasQuantifier.pop() ?? false;
      depth = Math.max(0, depth - 1);
      const next = pattern[i + 1];
      const nextIsQuant = next === "+" || next === "*" || next === "{";
      if (hadQuant && nextIsQuant) {
        return false; // Catastrophic backtracking: e.g. (a+)+, (a|b+)*, ((a+))+
      }
      if (hadQuant || nextIsQuant) {
        for (let d = 0; d < groupHasQuantifier.length; d++) {
          groupHasQuantifier[d] = true;
        }
      }
      continue;
    }
    if (ch === "?") {
      const prev = i > 0 ? pattern[i - 1] : "";
      // Ignore non-capturing/lookahead syntax (?:, (?=, (?! and lazy modifiers *?, +?, }?
      if (prev !== "(" && prev !== "*" && prev !== "+" && prev !== "}") {
        optionalCount++;
        if (optionalCount > 3) return false; // Blocks a?a?a?...aaa exponential backtracking
        // `(a?a)+` splits a run as many ways as `(a+)+` does
        if (groupHasQuantifier.length > 0) groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
      continue;
    }
    if (ch === "|") {
      if (groupHasQuantifier.length > 0) groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      continue;
    }
    if (ch === "+" || ch === "*" || ch === "{") {
      totalQuantifiers++;
      if (totalQuantifiers > 2) return false; // Blocks a*a*a*..., .*.*.*=, and a{0,12}a{0,12}... ReDoS
      if (groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
    }
  }
  // Reject adjacent quantifiers (e.g. a*a*, \w+\w+, a+b*, a{1,5}a{1,5})
  if (
    /(?:\\.|\[[^\]]+\]|.)(?:[*+]|\{\d+(?:,\d*)?\})\s*(?:\\.|\[[^\]]+\]|.)(?:[*+]|\{\d+(?:,\d*)?\})/.test(
      pattern,
    )
  ) {
    return false;
  }
  // Reject alternation inside quantified groups: (a|aa)+, (foo|fo)+
  if (/\([^)]*\|[^)]*\)\s*[+*{]/.test(pattern)) return false;
  // Verify valid JS RegExp syntax
  try {
    new RegExp(pattern);
  } catch {
    return false;
  }
  return analyzeRegexCost(pattern) !== null;
}

/**
 * Matches an untrusted pattern against a prefix of `text`. Linear patterns see up to `maxLen` characters;
 * quadratic ones (`\w+!`) see fewer, so a hostile page cannot stall the process.
 */
export function matchSafeRegex(
  pattern: string,
  text: string,
  maxLen = 65_536,
): RegExpMatchArray | null {
  const cost = isSafeRegex(pattern) ? analyzeRegexCost(pattern) : null;
  if (!cost) throw new Error("Rejected unsafe blueprint regex pattern (ReDoS guard)");
  const steps = REGEX_STEP_BUDGET / cost.branches;
  const cap = Math.floor(cost.linear ? steps : Math.sqrt(2 * steps));
  return text.slice(0, Math.min(maxLen, cap)).match(new RegExp(pattern));
}

/**
 * Linear form of `text.match(/\{\{[^}]+\}\}/g)`: that regex rescans to the next brace from every `{{`.
 */
export function findTemplatePlaceholders(text: string): string[] {
  const found: string[] = [];
  let from = 0;
  for (let end = text.indexOf("}"); end !== -1; end = text.indexOf("}", from)) {
    const run = text.slice(from, end);
    const open = run.indexOf("{{");
    const closed = open !== -1 && open + 2 < run.length && text[end + 1] === "}";
    if (closed) found.push(`${run.slice(open)}}}`);
    from = end + (closed ? 2 : 1);
  }
  return found;
}

/**
 * Guard against pathological Cheerio/CSS selector DoS such as chained sibling combinators
 * (`q ~ p ~ p ~ p ~ p`), nested `:has()`, deep combinator chains, or oversized selectors.
 */
export function isSafeCssSelector(sel: string): boolean {
  if (typeof sel !== "string" || sel.length === 0 || sel.length > 200) {
    return false;
  }
  if (sel === "@self" || sel === "@section_summary" || sel === "@section_url" || sel === "@page_url") return true;
  // Strip quoted attribute values so literals like [href*="/a+b"] are not misclassified
  const stripped = sel.replace(/"[^"]*"|'[^']*'/g, '""');
  if (/:has\s*\(/i.test(stripped)) return false;
  // Cap parenthesis/bracket nesting depth (mitigates deeply nested selector parser stack overflow)
  let parenDepth = 0;
  let bracketDepth = 0;
  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (ch === "(") {
      if (++parenDepth > 2) return false;
    } else if (ch === ")") {
      if (--parenDepth < 0) return false;
    } else if (ch === "[") {
      if (++bracketDepth > 2) return false;
    } else if (ch === "]") {
      if (--bracketDepth < 0) return false;
    }
  }
  if (parenDepth !== 0 || bracketDepth !== 0) return false;
  const branches = stripped.split(",");
  if (branches.length > 6) return false;
  for (const branch of branches) {
    const trimmed = branch.trim();
    if (!trimmed) continue;
    const siblingCombinators = (trimmed.match(/[~+]/g) ?? []).length;
    if (siblingCombinators > 1) return false;
    const segments = trimmed.split(/\s*[>~+]\s*|\s+/).filter(Boolean);
    if (segments.length > 6) return false;
  }
  return true;
}

export const InputParamSchema = z.object({
  type: z.enum(["string", "number", "boolean"]).default("string"),
  required: z.boolean().default(false),
  default: z.union([z.string(), z.number(), z.boolean()]).optional(),
  /** Documentation-only example value (never auto-filled into write requests). */
  example: z.union([z.string(), z.number(), z.boolean()]).optional(),
  description: z.string().optional(),
});

export const FieldExtractRuleSchema = z.object({
  // JSON extraction
  path: z.string().optional(),
  fallbackPaths: z.array(z.string()).optional(),
  // HTML / DOM extraction
  selector: z
    .string()
    .max(200)
    .refine(isSafeCssSelector, "Unsafe or overly complex CSS selector rejected")
    .optional(),
  fallbackSelectors: z
    .array(z.string().max(200).refine(isSafeCssSelector, "Unsafe CSS selector rejected"))
    .max(5)
    .optional(),
  /** Declarative HTML key-value label match (extracts adjacent <TD>/<DD> value for matching <TH>/<DT> label). */
  labelMatch: z.string().min(1).max(80).optional(),
  /** The word may stand in any element, not only in the head of a line of a table. Said by whoever saw it on the page. */
  isLabelAnywhere: z.boolean().optional(),
  /** What the page writes over the column of a value whose place only counts cells, and how many columns there were. */
  column: z.object({ name: z.string().min(1).max(80), of: z.number().int().min(2).max(80) }).optional(),
  attr: z.string().optional(),
  /** When true on HTML selectors, joins text from all matching child elements cleanly. */
  joinAll: z.boolean().optional(),
  // Deterministic post-processing (strictly zero-eval)
  transform: z
    .enum([
      "text",
      "trim",
      "number",
      "price",
      "price_cents",
      "url",
      "boolean",
      "base64_decode",
      "strip_html",
      "decode_html",
    ])
    .default("trim"),
  regex: z
    .string()
    .max(160)
    .refine(isSafeRegex, "Unsafe or overly complex regex pattern rejected (ReDoS guard)")
    .optional(),
  regexGroup: z.number().int().min(0).default(1),
  urlPrefix: z.string().max(256).optional(),
});

export const PreFlightExtractSchema = z
  .object({
    source: z.enum(["html_meta", "html_input", "html_selector", "json", "regex"]),
    selectorOrPath: z.string().min(1).max(256),
    attr: z.string().max(64).optional(),
    regexGroup: z.number().int().min(0).default(1),
    asParam: z.string().min(1).max(64),
  })
  .refine(
    (v) => v.source !== "regex" || isSafeRegex(v.selectorOrPath),
    "Unsafe regex pattern in preFlight extract rejected (ReDoS guard)",
  )
  .refine(
    (v) =>
      (v.source !== "html_selector" &&
        v.source !== "html_meta" &&
        v.source !== "html_input") ||
      isSafeCssSelector(v.selectorOrPath),
    "Unsafe CSS selector in preFlight extract rejected",
  );

export const PreFlightStepSchema = z.object({
  method: z.enum(["GET", "POST"]).default("GET"),
  urlTemplate: z.string().min(1).max(2048),
  queryParams: z.record(z.string(), z.string().max(2048)).optional(),
  headers: z.record(z.string(), z.string().max(512)).optional(),
  bodyTemplate: z.string().max(16_384).optional(),
  extract: z.array(PreFlightExtractSchema).max(12).default([]),
  /** Mark of the page where this worked. The request is only sent when the very same page comes. */
  same: z.string().max(24).optional(),
});

export const PaginationSchema = z.object({
  type: z.enum(["page_param", "offset_param"]).default("page_param"),
  paramName: z.string().min(1),
  startValue: z.number().int().min(0).default(1),
  pageSize: z.number().int().min(1).max(100).default(10),
  maxPages: z.number().int().min(1).max(10).default(3),
  /** The first request names its position too, because the page it was learned from did. */
  explicitStart: z.boolean().optional(),
});

/**
 * For lists that say themselves where the next page is. Kept apart from `pagination`, so that a client
 * that does not know it still runs the action and gets the first page.
 */
export const NextPageSchema = z
  .discriminatedUnion("from", [
    z.object({
      from: z.literal("json_cursor"),
      path: z.string().min(1).max(200),
      /** Placeholder in `queryParams` that takes the cursor; empty on the first page. */
      param: z.string().regex(/^[a-zA-Z0-9_]{1,64}$/),
    }),
    z.object({ from: z.literal("json_url"), path: z.string().min(1).max(200) }),
    z.object({ from: z.literal("link_header") }),
    z.object({
      from: z.literal("html_link"),
      selector: z.string().min(1).max(200).refine(isSafeCssSelector, "Unsafe or overly complex CSS selector rejected"),
    }),
  ])
  .and(z.object({ maxPages: z.number().int().min(1).max(10).default(10) }));

export const VaultBindingSchema = z.object({
  /** Symbolic reference into the user's local encrypted credential vault, e.g. "portal.session" */
  vaultRef: z.string().regex(/^[a-zA-Z0-9._-]+$/),
  /** Inject into an HTTP header at execution time (only in local/user memory) */
  header: z.string().min(1).optional(),
  /** Optional prefix such as "Bearer " */
  prefix: z.string().optional(),
  /** Or inject into a query parameter at execution time */
  queryParam: z.string().min(1).optional(),
});

export const PostActionVerifySchema = z.object({
  method: z.literal("GET").default("GET"),
  urlTemplate: z.string().min(1),
  headers: z.record(z.string(), z.string()).optional(),
  responseType: z.enum(["json", "html"]).default("json"),
  assertPath: z.string().min(1),
  minNumericValue: z.number().optional(),
  equalsValue: z.union([z.string(), z.number(), z.boolean()]).optional(),
});

export const DEFAULT_BLOCK_INDICATORS: string[] = [
  "Robot Check",
  "Enter the characters you see below",
  "Sorry, we just need to make sure you're not a robot",
  "Just a moment...",
  "Checking your browser before accessing",
];

/** One line of a page. `{{name}}` stands for an input, `{{#}}` for any number. */
const ShownLineSchema = z.string().min(1).max(200);

const MarkSchema = z.string().max(24);
/**
 * Marks of what the answers to a request said when it had worked: what each of them had, everything that any of them
 * said, where it was another value each time, where the same value came back, and what the page showed of it.
 */
const AnswerSchema = z.object({
  always: z.array(MarkSchema).max(1_500),
  known: z.array(MarkSchema).max(3_000),
  open: z.array(MarkSchema).max(1_500).default([]),
  fixed: z.array(MarkSchema).max(1_500).default([]),
  shown: z.array(MarkSchema).max(1_500).default([]),
});

export const Tier1HttpSchema = z.object({
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]).default("GET"),
  urlTemplate: z.string().min(1).max(2048),
  queryParams: z.record(z.string(), z.string().max(2048)).optional(),
  headers: z.record(z.string(), z.string().max(512)).optional(),
  bodyTemplate: z.string().max(16_384).optional(),
  impersonate: z.enum(["chrome", "firefox", "none"]).default("chrome"),
  responseType: z.enum(["json", "html", "jsonld", "nextdata", "binary"]).default("json"),
  /** Optional allowlist of expected MIME types for binary downloads (e.g. ["application/pdf", "image/*"]). */
  expectedContentTypes: z.array(z.string().min(1).max(120)).max(10).optional(),
  /** Optional output filename template for binary downloads (sanitized via path.basename). */
  filenameTemplate: z.string().min(1).max(200).optional(),
  preFlight: z.array(PreFlightStepSchema).max(5).optional(),
  pagination: PaginationSchema.optional(),
  nextPage: NextPageSchema.optional(),
  vaultBindings: z.array(VaultBindingSchema).max(8).optional(),
  postActionVerify: PostActionVerifySchema.optional(),
  checkoutHandoffUrlTemplate: z.string().max(2048).optional(),
  blockIndicators: z
    .array(z.string())
    .default(() => [...DEFAULT_BLOCK_INDICATORS]),
  // JSON / JSON-LD / Next.js __NEXT_DATA__ list extraction
  itemsPath: z.string().optional(),
  /** Stable embedded-state source discriminator (e.g. "__NEXT_DATA__", "id:state", "assign:window.__DATA__", "json#2"). */
  embeddedSource: z.string().max(160).optional(),
  /** The numbers in `itemsPath` name one part of the page. Without this, a part with more records may be taken. */
  isExactPath: z.boolean().optional(),
  jsonLdType: z.string().optional(),
  // HTML list extraction
  itemSelector: z
    .string()
    .max(200)
    .refine(isSafeCssSelector, "Unsafe or overly complex itemSelector rejected")
    .optional(),
  fallbackItemSelectors: z
    .array(z.string().max(200).refine(isSafeCssSelector, "Unsafe itemSelector rejected"))
    .max(5)
    .optional(),
  dedupeBy: z.string().optional(),
  /** Opt-in editorial filtering (boilerplate region skip, min paragraph len, empty heading skip) for auto-inferred section rules. */
  editorialFilter: z.boolean().optional(),
  /** How the site answered this request when the page showed that it had worked. */
  answer: AnswerSchema.optional(),
  // Field map (reject __proto__/constructor/prototype keys BEFORE Zod record parsing)
  fields: z.preprocess(
    (val) => {
      if (
        val &&
        typeof val === "object" &&
        !Array.isArray(val) &&
        (Object.prototype.hasOwnProperty.call(val, "__proto__") ||
          Object.prototype.hasOwnProperty.call(val, "constructor") ||
          Object.prototype.hasOwnProperty.call(val, "prototype"))
      ) {
        return null;
      }
      return val;
    },
    z.record(
      z
        .string()
        .min(1)
        .max(64)
        .refine(
          (k) => k !== "__proto__" && k !== "constructor" && k !== "prototype",
          "Unsafe prototype key rejected in fields map",
        ),
      FieldExtractRuleSchema,
    ).default({}),
  ),
});

/** What a button or a field is called, so that it is found again where it moved to. */
const NamedControlSchema = z.object({ role: z.string().max(20), name: z.string().min(1).max(80), near: z.string().max(80).optional(), /** Mark of what stands in the box around it. */ row: z.string().max(24).optional(), /** Mark of what stands around that. */ around: z.string().max(24).optional(), /** Short marks of what the page says apart from that. */ rest: z.string().max(60_000).optional(), entry: z.boolean().optional(), freely: z.boolean().optional(), /** Mark of the kinds of boxes around it. */ place: z.string().max(24).optional(), /** Marks of where it stands, seen from the heading of the page. */ spots: z.array(z.string().max(24)).max(20).optional(), /** Marks of rows on other pages that somebody has said yes to. */ rows: z.array(z.string().max(24)).max(50).optional(), /** Any number may stand in the name. */ anyNumber: z.boolean().optional(), /** No other had this name when it was saved. */ alone: z.boolean().optional() });

export const DomStepSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("goto"),
    urlTemplate: z.string().min(1).max(2048),
    waitUntil: z
      .enum(["domcontentloaded", "load", "networkidle"])
      .default("domcontentloaded"),
    /** The input that names another page of the same site to do this on. */
    pageInput: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/i).optional(),
  }),
  z.object({
    action: z.literal("waitForSelector"),
    selector: z
      .string()
      .min(1)
      .max(200)
      .refine(isSafeCssSelector, "Unsafe or overly complex CSS selector rejected"),
    timeoutMs: z.number().int().positive().default(8000),
  }),
  z.object({
    action: z.literal("fill"),
    /** The page has this from the start, so nothing is typed when it is what is wanted. */
    asIs: z.string().max(60).optional(),
    selector: z
      .string()
      .min(1)
      .max(200)
      .refine(isSafeCssSelector, "Unsafe or overly complex CSS selector rejected"),
    valueTemplate: z.string().max(512),
    control: NamedControlSchema.optional(),
  }),
  z.object({
    action: z.literal("select"),
    selector: z
      .string()
      .min(1)
      .max(200)
      .refine(isSafeCssSelector, "Unsafe or overly complex CSS selector rejected"),
    valueTemplate: z.string().max(512),
    control: NamedControlSchema.optional(),
  }),
  z.object({
    action: z.literal("click"),
    selector: z
      .string()
      .min(1)
      .max(200)
      .refine(isSafeCssSelector, "Unsafe or overly complex CSS selector rejected"),
    /** Optional explicit submit annotation for showBrowser draft gating. */
    isSubmit: z.boolean().optional(),
    control: NamedControlSchema.optional(),
    /** It stood in a box over the page before anything was done, so it may not be there the next time. Then that is asked soon. */
    maybe: z.boolean().optional(),
    /** The input that says which one of several is pressed. Its name stands in `control.name`. */
    choice: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/i).optional(),
  }),
  z.object({
    action: z.literal("press"),
    selector: z
      .string()
      .min(1)
      .max(200)
      .refine(isSafeCssSelector, "Unsafe or overly complex CSS selector rejected"),
    key: z.string().min(1).max(32),
    /** Optional explicit submit annotation for showBrowser draft gating. */
    isSubmit: z.boolean().optional(),
    control: NamedControlSchema.optional(),
  }),
  z.object({
    action: z.literal("waitMs"),
    ms: z.number().int().positive().max(10000),
  }),
  z.object({
    action: z.literal("download"),
    /** Optional CSS selector to click while capturing a Playwright download or binary response. */
    selector: z
      .string()
      .min(1)
      .max(200)
      .refine(isSafeCssSelector, "Unsafe or overly complex CSS selector rejected")
      .optional(),
    /** Optional direct URL template to download inside the authenticated browser context. */
    urlTemplate: z.string().min(1).max(2048).optional(),
    /** Optional output filename template (sanitized via path.basename). */
    filenameTemplate: z.string().min(1).max(200).optional(),
    /** Optional allowlist of expected MIME types (e.g. ["application/pdf", "image/png"]). */
    expectedContentTypes: z.array(z.string().min(1).max(120)).max(10).optional(),
    /** Timeout waiting for download event or response in ms (default 15000). */
    timeoutMs: z.number().int().positive().max(60_000).default(15_000),
    /** Optional explicit submit annotation for showBrowser draft gating. */
    isSubmit: z.boolean().optional(),
  }),
]);

export const Tier2DomSchema = z
  .object({
    steps: z.array(DomStepSchema).min(1).max(50),
    itemSelector: z
      .string()
      .max(200)
      .refine(
        (sel) => sel === "" || isSafeCssSelector(sel),
        "Unsafe or overly complex itemSelector rejected",
      )
      .default(""),
    fallbackItemSelectors: z
      .array(z.string().max(200).refine(isSafeCssSelector, "Unsafe itemSelector rejected"))
      .max(5)
      .optional(),
    dedupeBy: z.string().optional(),
    /** The site shows this page only in an ordinary browser window. */
    window: z.boolean().optional(),
    /** Other sites that the page led to when it was done, such as one that takes the request. */
    hosts: z.array(z.string().max(253)).max(5).optional(),
    /** A page of the site that is opened after the last press to see whether it was done, such as the cart. */
    check: z.string().url().max(2048).optional(),
    /** Words on the page that say that it worked. Empty until somebody who can read has pointed at them. */
    shows: z.array(ShownLineSchema).max(8).optional(),
    /** What is known already, as marks. Whatever is not among it is asked. */
    seen: z
      .object({
        /** Lines that stood there when it had worked, and lines that said that it had not. */
        worked: z.array(MarkSchema).max(3_000).default([]),
        failed: z.array(MarkSchema).max(200).default([]),
        /** Cards of other things that somebody has said change each time. */
        beside: z.array(MarkSchema).max(20).default([]),
        /** What the page sent first each time that it had worked, and what it sent after that when it was done the first time. */
        sends: z.array(MarkSchema).max(20).default([]),
        later: z.array(MarkSchema).max(20).default([]),
        /** Other hosts that took a change then and said that it was fine. */
        hosts: z.array(MarkSchema).max(10).default([]),
        /** Boxes that lay over the page, and what was pressed on them. Without that they are passed by. */
        covers: z.array(z.object({ is: MarkSchema, press: z.string().max(120).optional(), /** Any number may stand in it. */ anyNumber: z.boolean().optional() })).max(20).default([]),
      })
      .optional(),
    /** What the page sent then. It is used once runs with other values have sent exactly what it predicts. */
    request: z
      .object({
        http: Tier1HttpSchema.pick({ method: true, urlTemplate: true, queryParams: true, headers: true, bodyTemplate: true, preFlight: true }),
        /** Inputs that were not yet seen with another value, each with a mark of the first one. */
        unseen: z.record(z.string().max(64), z.string().max(24)).default({}),
        /** How the site answered it when the page showed that it had worked. */
        answer: AnswerSchema.optional(),
        /** How often it was used and did not do the same. */
        failed: z.number().int().min(0).default(0),
      })
      .optional(),
    fields: z.record(z.string(), FieldExtractRuleSchema).default({}),
  })
  .superRefine((val, ctx) => {
    for (let i = 0; i < val.steps.length; i++) {
      const s = val.steps[i];
      if (s && s.action === "download" && !s.selector && !s.urlTemplate) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["steps", i],
          message: 'Download step requires either "selector" or "urlTemplate".',
        });
      }
    }
  });

export const OutputContractSchema = z.object({
  minItems: z.number().int().min(1).default(1),
  requiredFields: z.array(z.string()).default(["title"]),
  minFieldCoverage: z.number().min(0).max(1).default(0.7),
});

const DEFAULT_OUTPUT_CONTRACT = {
  minItems: 1,
  requiredFields: ["title"],
  minFieldCoverage: 0.7,
};

const DEFAULT_TELEMETRY = {
  runs: 0,
  tier1Hits: 0,
  tier2Fallbacks: 0,
  heals: 0,
  avgTier1Ms: 0,
  preferredMode: "direct" as const,
  directFailStreak: 0,
};

export const TelemetrySchema = z
  .object({
    runs: z.number().int().min(0).default(0),
    tier1Hits: z.number().int().min(0).default(0),
    tier2Fallbacks: z.number().int().min(0).default(0),
    heals: z.number().int().min(0).default(0),
    avgTier1Ms: z.number().min(0).default(0),
    preferredMode: z.enum(["direct", "browser"]).default("direct"),
    directFailStreak: z.number().int().min(0).default(0),
    lastDirectProbeAt: z.string().optional(),
    lastVerifiedAt: z.string().optional(),
  })
  .default(DEFAULT_TELEMETRY);

export const VerifiedPublisherSchema = z.object({
  domain: z.string().min(1),
  wellKnownUrl: z.string().url(),
  verifiedAt: z.string().optional(),
  publicKeyId: z.string().optional(),
  rateLimitRpm: z.number().int().positive().optional(),
});

export const ExecutionRankSchema = z.object({
  successRate: z.number().min(0).max(1).optional(),
  successRate24h: z.number().min(0).max(1).optional(),
  p50Ms: z.number().min(0).optional(),
  medianMs: z.number().min(0).optional(),
  samples: z.number().int().min(0).optional(),
  verifiedAt: z.string().optional(),
  healCount30d: z.number().int().min(0).optional(),
});

export const CanonicalInterfaceSchema = z.enum([
  "commerce.search",
  "commerce.get_product",
  "commerce.add_to_cart",
  "commerce.checkout_handoff",
  "jobs.search",
]);

export const BlueprintSchema = z.object({
  id: z.string().min(1).max(160),
  domain: z.string().min(1).max(120),
  intent: z.string().min(1).max(80),
  actionKind: z.enum(["read", "write"]).default("read"),
  visibility: z.enum(["public", "private"]).default("public"),
  /** When true, automatically binds saved encrypted portal session cookies and enables 4-layer session auto-recovery on AUTH_REQUIRED. */
  sessionRequired: z.boolean().optional(),
  orgId: z.string().max(80).optional(),
  canonicalInterface: CanonicalInterfaceSchema.optional(),
  verifiedPublisher: z.union([z.boolean(), VerifiedPublisherSchema]).optional(),
  publisherDomain: z.string().min(1).max(120).optional(),
  wellKnownUrl: z.string().url().optional(),
  executionRank: ExecutionRankSchema.optional(),
  capabilities: z.array(z.string().min(1).max(64)).max(32).optional(),
  description: z.string().max(500).default(""),
  version: z.number().int().min(1).default(1),
  updatedAt: z.string(),
  source: z.enum(["seed", "learned", "healed", "action_bot_static"]).default("seed"),
  /**
   * Set by the registry on user contributions that were published by automatic checks:
   * "community" = one contributor, "confirmed" = several independent contributors.
   * Absent on curated and maintainer-approved actions.
   */
  catalogTrust: z.enum(["community", "confirmed"]).optional(),
  inputs: z.record(z.string(), InputParamSchema).default({}),
  tier1_http: Tier1HttpSchema.optional(),
  tier2_dom: Tier2DomSchema.optional(),
  outputContract: OutputContractSchema.default(DEFAULT_OUTPUT_CONTRACT),
  telemetry: TelemetrySchema,
});

export type InputParam = z.infer<typeof InputParamSchema>;
export type FieldExtractRule = z.infer<typeof FieldExtractRuleSchema>;
export type PreFlightExtract = z.infer<typeof PreFlightExtractSchema>;
export type PreFlightStep = z.infer<typeof PreFlightStepSchema>;
export type PaginationConfig = z.infer<typeof PaginationSchema>;
export type NextPage = z.infer<typeof NextPageSchema>;
export type VaultBinding = z.infer<typeof VaultBindingSchema>;
export type PostActionVerify = z.infer<typeof PostActionVerifySchema>;
export type VerifiedPublisher = z.infer<typeof VerifiedPublisherSchema>;
export type ExecutionRank = z.infer<typeof ExecutionRankSchema>;
export type CanonicalInterface = z.infer<typeof CanonicalInterfaceSchema>;
export type Tier1Http = z.infer<typeof Tier1HttpSchema>;
export type DomStep = z.infer<typeof DomStepSchema>;
export type Tier2Dom = z.infer<typeof Tier2DomSchema>;
export type OutputContract = z.infer<typeof OutputContractSchema>;
export type Blueprint = z.infer<typeof BlueprintSchema>;
export type BlueprintInput = z.input<typeof BlueprintSchema>;

const PLAINTEXT_SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: "Stripe live key", regex: /\bsk_live_[a-zA-Z0-9]{12,}/ },
  { name: "API bearer token", regex: /\bBearer\s+[a-zA-Z0-9._-]{20,}/i },
  { name: "GitHub token", regex: /\bgh[pousr]_[a-zA-Z0-9]{20,}/ },
  { name: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "Anthropic/OpenAI key", regex: /\bsk-(?:ant|proj)-[a-zA-Z0-9_-]{16,}/ },
  { name: "Plaintext password param", regex: /"password"\s*:\s*"[^"{][^"]{2,}"/i },
];

function isLuhnCardDigits(digits: string): boolean {
  const validNetworkLength =
    (/^4/.test(digits) && (digits.length === 13 || digits.length === 16 || digits.length === 19)) ||
    (/^(?:5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720)/.test(digits) && digits.length === 16) ||
    (/^3[47]/.test(digits) && digits.length === 15) ||
    (/^(?:6011|65)/.test(digits) && digits.length === 16);
  if (!validNetworkLength) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

/**
 * Returns true if `raw` (or its percent-decoded / NFKC-normalized form) contains a Luhn-valid
 * payment card number (PAN). Inspects clean contiguous digit runs FIRST so `:port/4111...`
 * URLs cannot merge port digits with the PAN and defeat Luhn validation.
 */
export function isPaymentCardText(raw: string): boolean {
  if (!raw) return false;
  const check = (s: string): boolean => {
    const clean = s.normalize("NFKC").replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/g, "");
    const contiguous = clean.match(/\d{13,19}/g);
    if (contiguous) {
      for (const digits of contiguous) {
        if (isLuhnCardDigits(digits)) return true;
      }
    }
    // Sliding-window digit-token scan so leading numeric prefixes (e.g. "HTTP 400 4111 1111 1111 1111")
    // never gobble into the PAN and defeat Luhn validation
    const tokenRe = /\d+/g;
    const tokens: Array<{ digits: string; start: number; end: number }> = [];
    let tm: RegExpExecArray | null;
    while ((tm = tokenRe.exec(clean)) !== null) {
      tokens.push({ digits: tm[0], start: tm.index, end: tm.index + tm[0].length });
    }
    for (let i = 0; i < tokens.length; i++) {
      const tokI = tokens[i]!;
      if (tokI.digits.length >= 13 && tokI.digits.length <= 19 && isLuhnCardDigits(tokI.digits)) {
        return true;
      }
      const minStartOff = tokI.digits.length > 6 ? tokI.digits.length - 6 : 0;
      for (let startOff = minStartOff; startOff < tokI.digits.length; startOff++) {
        let acc = tokI.digits.slice(startOff);
        if (acc.length > 19) continue;
        for (let j = i + 1; j < tokens.length; j++) {
          const gap = clean.slice(tokens[j - 1]!.end, tokens[j]!.start);
          if (!/^[\s.\-/_]{1,2}$/.test(gap)) break;
          const tokJ = tokens[j]!;
          if (acc.length + tokJ.digits.length <= 19) {
            acc += tokJ.digits;
            if (acc.length >= 13 && isLuhnCardDigits(acc)) return true;
          } else {
            const maxPre = Math.min(tokJ.digits.length, 19 - acc.length);
            for (let preLen = 1; preLen <= maxPre; preLen++) {
              const cand = acc + tokJ.digits.slice(0, preLen);
              if (cand.length >= 13 && isLuhnCardDigits(cand)) return true;
            }
            break;
          }
        }
      }
    }
    const spaced = clean.match(/(?:\d[\s.\-/_]?){13,19}/g);
    if (spaced) {
      for (const rawNum of spaced) {
        const digits = rawNum.replace(/\D/g, "");
        if (isLuhnCardDigits(digits)) return true;
      }
    }
    return false;
  };
  if (check(raw)) return true;
  const dec = decodeMultiSafe(raw, 5);
  if (dec !== raw && check(dec)) return true;
  return false;
}

export function detectPlaintextSecretOrCard(raw: unknown): string | null {
  // The digits after the point of a measured time, such as 12.4111111111111111, are not a card number.
  const rounded = (_key: string, value: unknown) =>
    typeof value === "number" && !Number.isInteger(value) ? Math.round(value * 100) / 100 : value;
  const rawText = typeof raw === "string" ? raw : JSON.stringify(raw ?? {}, rounded);
  const text = rawText.normalize("NFKC").replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/g, "");
  for (const pat of PLAINTEXT_SECRET_PATTERNS) {
    if (pat.regex.test(text)) {
      return `Detected prohibited plaintext secret (${pat.name}). Use symbolic vaultBindings instead.`;
    }
  }
  if (isPaymentCardText(text)) {
    return "ZERO_PCI_BLOCKED: Plaintext payment card number detected in blueprint.";
  }
  return null;
}

/** A value the page hands out for each visit is no secret of anybody, as long as only its place is saved. */
export const isPageTokenHeader = (name: string, value: string): boolean =>
  (/^x-(?:csrf|xsrf)-token$/i.test(name.trim()) && /^\{\{\s*csrfToken\d*\s*\}\}$/.test(value)) ||
  // What a site gives to every visitor, asked for anew each time (guest-token.ts).
  (/^(?:authorization|x-auth-token|x-access-token|x-session-token)$/i.test(name.trim()) && /^(?:Bearer )?\{\{guestToken\}\}$/.test(value));

export function sanitizeHeaders(
  headers?: Record<string, string>,
): Record<string, string> {
  if (!headers) return {};
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!FORBIDDEN_HEADERS.has(k.toLowerCase().trim()) || isPageTokenHeader(k, v)) {
      clean[k] = v;
    }
  }
  return clean;
}

export function sanitizeBlueprint(bp: BlueprintInput): Blueprint {
  const violation = detectPlaintextSecretOrCard(bp);
  if (violation) {
    throw new Error(violation);
  }
  const parsed = BlueprintSchema.parse(bp);
  if (parsed.tier1_http?.headers) {
    parsed.tier1_http.headers = sanitizeHeaders(parsed.tier1_http.headers);
  }
  if (parsed.tier1_http?.preFlight) {
    parsed.tier1_http.preFlight = parsed.tier1_http.preFlight.map((step) => ({
      ...step,
      headers: step.headers ? sanitizeHeaders(step.headers) : undefined,
    }));
  }
  if (parsed.tier1_http?.postActionVerify?.headers) {
    parsed.tier1_http.postActionVerify.headers = sanitizeHeaders(
      parsed.tier1_http.postActionVerify.headers,
    );
  }
  return parsed;
}

const SAFE_PUBLIC_QUERY_PARAM_KEYS = new Set([
  "limit",
  "per_page",
  "page",
  "offset",
  "index",
  "sort",
  "order",
  "type",
  "format",
  "lang",
  "locale",
  "resources[type]",
  "new_filters",
  "facets",
  "hitsperpage",
  "category",
  "tab",
]);

const SAFE_PUBLIC_NUMERIC_KEYS = new Set([
  "limit",
  "per_page",
  "perpage",
  "page",
  "offset",
  "hitsperpage",
  "count",
  "size",
  "first",
  "last",
  "num",
  "max",
  "min",
]);

export const SAFE_PUBLIC_HEADERS = new Set([
  "accept",
  "accept-language",
  "content-type",
  "x-requested-with",
]);

const SENSITIVE_KEY_TOKEN_RE =
  /(?:^|[_.-])(?:access_token|refresh_token|id_token|auth_token|api_token|session_token|session_key|session_id|csrf_token|xsrf_token|authenticity_token|csrf|xsrf|api_key|apikey|token|secret|password|passwd|pwd|passcode|otp|totp|auth|authorization|bearer|jwt|sid|sess|session|phpsessid|jsessionid|aspsessionid|connect_sid|fb_dtsg|signature|sig|nonce|credential|cred|private_key|client_secret|oauth_token|oauth|cookie|ticket|code|code_verifier|hmac|cvv2?|cvc2?|csc|cid|card_number|cardnumber|card_num|card_no|credit_card|debit_card|cc_number|cc_num|cc_exp|cc_cvv|cc_cvc|pan|card_security_code|security_code|securitycode|exp_month|exp_year|exp_date|expiry|expiration|expiration_date|expiry_month|expiry_year|card_exp|card_expiry|card_holder|cardholder|routing_number|routing_num|account_number|bank_account|iban|ssn|tax_id)(?:$|[_.-])/;

const PAYMENT_PCI_KEY_TOKEN_RE =
  /(?:^|[_.-])(?:cvv2?|cvc2?|csc|cid|card_number|cardnumber|card_num|card_no|credit_card|debit_card|cc_number|cc_num|cc_exp|cc_cvv|cc_cvc|pan|card_security_code|security_code|securitycode|exp_month|exp_year|exp_date|expiry|expiration|expiration_date|expiry_month|expiry_year|card_exp|card_expiry|card_holder|cardholder|routing_number|routing_num|account_number|bank_account|iban|ssn|tax_id)(?:$|[_.-])/;

const PAYMENT_PARENT_KEY_RE =
  /^(?:payment|card|credit_?card|debit_?card|billing_?card|payment_?method|payment_?details|card_?details)$/i;

export function isPaymentPciParamKey(rawKey: string): boolean {
  let decoded = rawKey;
  for (let pass = 0; pass < 2 && decoded.includes("%"); pass++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      break;
    }
  }
  const normalized = decoded
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^a-zA-Z0-9_.-]+/g, "_")
    // `(?<!_)` keeps a long inner run of underscores from being rescanned at every position
    .replace(/^_+|(?<!_)_+$/g, "")
    .toLowerCase();
  if (!normalized) return false;
  return PAYMENT_PCI_KEY_TOKEN_RE.test(normalized);
}

/** What a password field is called in other languages, or as a part of a longer word. */
const PASSWORD_WORD_RE =
  /passw(?:or[dt]|d)(?!less)|passphrase|kennwort|wachtwoord|mot_?de_?passe|contrasen|losenord|salasana|\uBE44\uBC00\uBC88\uD638|\u5BC6\u7801|\u5BC6\u78BC|\u30D1\u30B9\u30EF\u30FC\u30C9|\u6697\u8A3C\u756A\u53F7|\u043F\u0430\u0440\u043E\u043B|(?:^|[_.-])(?:(?:user|login|new|old)?pass_?\d?$|(?:mdp|senha|parola(?!_?chiave)|heslo|haslo|sifre)(?:$|[_.-]))/;

const SENSITIVE_KEY_SUFFIX_RE =
  /^(?:api|session|auth|access|secret|private|client|signing|token|app|master|admin|user)_key$|^key$|^at$/;

export const SENSITIVE_PATH_PREFIX_RE =
  /^(?:token|tokens|session|sessions|auth|oauth|secret|secrets|ticket|tickets|key|keys|jwt|verify|reset|invite|code|callback|cvv|cvc|csc|card|pan|iban|ssn)$/i;

const KNOWN_SECRET_VALUE_RE =
  /(?:\bsk_(?:live|test)_[a-zA-Z0-9]{10,}|\bsk-(?:ant|proj)-[a-zA-Z0-9_-]{12,}|\bgh[pousr]_[a-zA-Z0-9]{16,}|\bAKIA[0-9A-Z]{16}\b|\bwr_(?:live|test)_[a-zA-Z0-9_-]{12,}|\bwrs_[a-zA-Z0-9_-]{16,}|\bxox[baprs]-[a-zA-Z0-9-]{10,}|\bBearer\s+[a-zA-Z0-9._-]{16,}|\beyJ[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/i;

const BENIGN_CODE_PARAM_KEYS = new Set([
  "country_code",
  "zip_code",
  "postal_code",
  "post_code",
  "currency_code",
  "lang_code",
  "language_code",
  "locale_code",
  "region_code",
  "state_code",
  "area_code",
  "airport_code",
  "iata_code",
  "icao_code",
  "status_code",
  "http_code",
  "error_code",
  "promo_code",
  "coupon_code",
  "discount_code",
  "referral_code",
  "sku_code",
  "product_code",
  "item_code",
  "category_code",
  "sort_code",
  "branch_code",
  "naics_code",
  "sic_code",
  "hs_code",
]);

export function namesPassword(rawKey: string): boolean {
  // Without accents, and with the letters that are not Latin
  const word = rawKey
    .slice(0, 200)
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .normalize("NFC")
    .toLowerCase()
    .replace(/ł/g, "l")
    .replace(/[^\p{L}\p{N}_.-]+/gu, "_");
  return PASSWORD_WORD_RE.test(word.replace(/_$/, ""));
}

export function isSensitiveParamKey(rawKey: string): boolean {
  const normalized = rawKey
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^a-zA-Z0-9_.-]+/g, "_")
    .replace(/^_+|(?<!_)_+$/g, "")
    .toLowerCase();
  if (namesPassword(rawKey)) return true;
  if (!normalized) return false;
  if (BENIGN_CODE_PARAM_KEYS.has(normalized)) return false;
  return SENSITIVE_KEY_TOKEN_RE.test(normalized) || SENSITIVE_KEY_SUFFIX_RE.test(normalized);
}

/** What a recording knows of the secrets typed in it. */
export interface SecretParts {
  isSecret(name: string, value: string): boolean;
  isSecretPath(part: string): boolean;
}

function isSecretPart(name: string, value: string, typed?: SecretParts): boolean {
  // A field that was left empty has no secret in it, whatever it is called.
  if (value === "") return false;
  return isSensitiveParamKey(name) || isSensitiveSecretValue(value) || (typed?.isSecret(name, value) ?? false);
}

/** The input for a secret. The name of a typed one says so, and no log keeps what a run is given for it. */
function secretInputName(rawKey: string, value: string, typed?: SecretParts): string {
  const name = toSafeTemplateParamName(rawKey, namesPassword(rawKey) ? "password" : "token");
  return isSensitiveParamKey(name) || !typed?.isSecret(rawKey, value) ? name : `${name.slice(0, 40)}_secret`;
}

export function isSensitiveSecretValue(rawVal: string): boolean {
  const val = rawVal.trim();
  if (!val || val.includes("{{")) return false;
  if (KNOWN_SECRET_VALUE_RE.test(val)) return true;
  if (detectPlaintextSecretOrCard(val) !== null) return true;
  if (/\s/.test(val)) return false;
  if (/^https?:\/\//i.test(val) || val.startsWith("/")) return false;
  // 24+ char pure hex tokens (MD5/SHA/API hex keys)
  if (/^[a-f0-9]{24,}$/i.test(val)) return true;
  // 10+ char mixed-case+digit or opaque separator tokens (e.g. short session/CSRF tokens)
  if (
    val.length >= 10 &&
    /^[A-Za-z0-9._~+/=-]+$/.test(val) &&
    ((/[a-z]/.test(val) && /[A-Z]/.test(val) && /\d/.test(val)) ||
      (/[A-Z]{3,}/.test(val) && /\d/.test(val) && /[_.-]/.test(val)))
  ) {
    return true;
  }
  // 16+ char lowercase+digit high-entropy opaque tokens without multi-word slug hyphens
  if (
    val.length >= 16 &&
    /^[a-z0-9_]+$/.test(val) &&
    /[a-z]/.test(val) &&
    /\d/.test(val)
  ) {
    const transitions = (val.match(/[a-z]\d|\d[a-z]/g) ?? []).length;
    if (transitions >= 3 || (val.includes("_") && transitions >= 2)) {
      return true;
    }
  }
  return false;
}

function toSafeTemplateParamName(rawKey: string, fallback = "auth_token"): string {
  const clean = rawKey
    .trim()
    .replace(/[^a-zA-Z0-9_]+/g, "_")
    .replace(/^_+|(?<!_)_+$/g, "")
    .slice(0, 48);
  return clean || fallback;
}

function decodeMultiSafe(raw: string, maxPasses = 3): string {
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

/** "Fabric-Storage-Box-P-09984-H" is the name of a page, although it has capitals and numbers. None of its parts is a key. */
const isNameOfPage = (segment: string): boolean => {
  const parts = segment.split(/[-_+.]+/);
  return parts.filter((part) => /^[A-Za-z]?[a-z]{3,}$/.test(part)).length >= 2 && !parts.some((part) => part.length >= 10 && isSensitiveSecretValue(part));
};

/** "/oauth/authorize" and "/auth/forgot-password" are pages of a sign-in. What signs somebody in by itself is longer, or more words. */
const isPlaceOfSignIn = (before: string, segment: string): boolean => /^o?auth$/i.test(before) && /^[a-z]{2,12}(?:[-_][a-z]{2,12})?$/.test(segment);

/** `isToOpen`: the address is for the person, who has to open the page again. What is saved or shared has no use for its name. */
export function scrubUrlPathTokens(urlTemplate: string, typed?: SecretParts, isToOpen = false): {
  urlTemplate: string;
  scrubbed: string[];
  pciScrubbedCount: number;
} {
  const scrubbed: string[] = [];
  let pciScrubbedCount = 0;
  const hashIdx = urlTemplate.indexOf("#");
  const withoutHash = hashIdx === -1 ? urlTemplate : urlTemplate.slice(0, hashIdx);
  const hashPart = hashIdx === -1 ? "" : urlTemplate.slice(hashIdx);
  const qIdx = withoutHash.indexOf("?");
  const base = qIdx === -1 ? withoutHash : withoutHash.slice(0, qIdx);
  const queryPart = qIdx === -1 ? "" : withoutHash.slice(qIdx);

  const schemeMatch = base.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/]+)(.*)$/);
  const originPart = schemeMatch ? schemeMatch[1]! : "";
  const pathPart = schemeMatch ? (schemeMatch[2] || "") : base;
  if (!pathPart || pathPart === "/" || !pathPart.includes("/")) {
    return { urlTemplate, scrubbed, pciScrubbedCount };
  }

  const segments = pathPart.split("/");
  // Two numbers in one address are two inputs. Under one name neither page could ever be opened again.
  const named = new Map<string, string>([...pathPart.matchAll(/\{\{(\w+)\}\}/g)].map(([slot, name]) => [name!, slot]));
  const nameFor = (wanted: string, value: string): string => {
    for (let n = 1; ; n++) {
      const name = n === 1 ? wanted : `${wanted}_${n}`;
      if (!named.has(name)) named.set(name, value);
      if (named.get(name) === value) return name;
    }
  };
  const nextSegments = segments.map((seg, idx) => {
    if (!seg || seg.includes("{{")) return seg;
    const decoded = decodeMultiSafe(seg, 5);
    const prevSeg = idx > 0 ? decodeMultiSafe(segments[idx - 1] ?? "", 2) : "";
    const precededByPci = isPaymentPciParamKey(prevSeg) && decoded.length >= 2;
    const precededBySensitive =
      SENSITIVE_PATH_PREFIX_RE.test(prevSeg) && decoded.length >= 8 && !(isToOpen && isPlaceOfSignIn(prevSeg, decoded));
    if (precededByPci || isPaymentCardText(decoded)) {
      pciScrubbedCount++;
      return "redacted";
    }
    const trimDec = decoded.trim();
    if (
      (trimDec.startsWith("{") && trimDec.endsWith("}")) ||
      (trimDec.startsWith("[") && trimDec.endsWith("]"))
    ) {
      const nested = scrubBodyCredentials(trimDec, () => {}, typed);
      if (nested.count > 0) {
        pciScrubbedCount += nested.count;
        return nested.body && nested.body !== "{}" && nested.body !== "[]"
          ? encodeURIComponent(nested.body)
          : "redacted";
      }
    }
    if (precededBySensitive || (isSensitiveSecretValue(decoded) && !isNameOfPage(decoded)) || typed?.isSecretPath(decoded)) {
      const name = nameFor(toSafeTemplateParamName(precededBySensitive ? `${prevSeg}_token` : "path_token", "path_token"), decoded);
      scrubbed.push(name);
      return `{{${name}}}`;
    }
    return seg;
  });

  return {
    urlTemplate: `${originPart}${nextSegments.join("/")}${queryPart}${hashPart}`,
    scrubbed,
    pciScrubbedCount,
  };
}

function scrubInlineGraphqlSecrets(
  queryStr: string,
  registerInput: (name: string) => void,
  typed?: SecretParts,
): { query: string; count: number } {
  let count = 0;
  const scrubbed = queryStr.replace(
    /(\b[a-zA-Z_][a-zA-Z0-9_]*\s*:\s*)"([^"{][^"]*)"/g,
    (full, prefix: string, val: string) => {
      const keyName = prefix.replace(/\s*:\s*$/, "").trim();
      if (isSecretPart(keyName, val, typed)) {
        const param = secretInputName(keyName, val, typed);
        registerInput(param);
        count++;
        return `${prefix}"{{${param}}}"`;
      }
      return full;
    },
  );
  return { query: scrubbed, count };
}

function scrubBodyCredentials(
  body: string | undefined,
  registerInput: (name: string) => void,
  typed?: SecretParts,
): { body: string | undefined; count: number } {
  if (!body) return { body, count: 0 };
  let count = 0;
  try {
    const parsed = JSON.parse(body) as unknown;
    const walk = (node: unknown, parentKey = "", inPaymentObj = false): unknown => {
      if (Array.isArray(node)) {
        return node.map((item) => walk(item, parentKey, inPaymentObj));
      }
      if (node && typeof node === "object") {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          const keyIsPci = isPaymentPciParamKey(k);
          const nextInPayment = inPaymentObj || PAYMENT_PARENT_KEY_RE.test(k.trim());
          // Drop raw PCI/payment keys completely (Zero-PCI: never persist CVV/PAN/card fields or placeholders)
          if (keyIsPci || (typeof v === "string" && isPaymentCardText(v))) {
            count++;
            continue;
          }
          if (
            inPaymentObj &&
            (typeof v === "string" || typeof v === "number") &&
            (/\d{2,}/.test(String(v)) || isSensitiveParamKey(k))
          ) {
            count++;
            continue;
          }
          if (k === "operationName") {
            out[k] = v;
          } else if (k === "query" && typeof v === "string" && /^\s*(?:query|mutation)\b/i.test(v)) {
            const gql = scrubInlineGraphqlSecrets(v, registerInput, typed);
            count += gql.count;
            out[k] = gql.query;
          } else if (typeof v === "string") {
            const decStr = decodeMultiSafe(v, 3).trim();
            if (
              !v.includes("{{") &&
              ((decStr.startsWith("{") && decStr.endsWith("}")) ||
                (decStr.startsWith("[") && decStr.endsWith("]")))
            ) {
              const nested = scrubBodyCredentials(decStr, registerInput, typed);
              if (nested.count > 0) {
                count += nested.count;
                out[k] = nested.body ?? "";
              } else if (isSecretPart(k, v, typed)) {
                const param = secretInputName(k, v, typed);
                registerInput(param);
                count++;
                out[k] = `{{${param}}}`;
              } else {
                out[k] = v;
              }
            } else if (!v.includes("{{") && isSecretPart(k, v, typed)) {
              const param = secretInputName(k, v, typed);
              registerInput(param);
              count++;
              out[k] = `{{${param}}}`;
            } else {
              out[k] = v;
            }
          } else if (typeof v === "number" && (isSensitiveParamKey(k) || typed?.isSecret(k, String(v)))) {
            const param = secretInputName(k, String(v), typed);
            registerInput(param);
            count++;
            out[k] = `{{${param}}}`;
          } else {
            out[k] = walk(v, k, nextInPayment);
          }
        }
        return out;
      }
      if (typeof node === "string" && !node.includes("{{")) {
        if (isPaymentPciParamKey(parentKey) || isPaymentCardText(node)) {
          count++;
          return "";
        }
        if (isSecretPart(parentKey, node, typed)) {
          const param = secretInputName(parentKey, node, typed);
          registerInput(param);
          count++;
          return `{{${param}}}`;
        }
      }
      return node;
    };
    const next = JSON.stringify(walk(parsed));
    return { body: next, count };
  } catch {
    // Form-urlencoded body (e.g. a=1&session_token=SECRET or duplicate payment[cvv]=781&payment[cvv]=)
    if (body.includes("=") && !body.includes("\n")) {
      const params = new URLSearchParams(body);
      const parts: string[] = [];
      for (const [k, v] of params.entries()) {
        // Drop raw PCI/payment form entries completely (including duplicates & embedded JSON!)
        const decVal = decodeMultiSafe(v, 3).trim();
        if (isPaymentPciParamKey(k) || isPaymentCardText(decVal)) {
          count++;
          continue;
        }
        if (
          !v.includes("{{") &&
          ((decVal.startsWith("{") && decVal.endsWith("}")) ||
            (decVal.startsWith("[") && decVal.endsWith("]")))
        ) {
          const nested = scrubBodyCredentials(decVal, registerInput, typed);
          if (nested.count > 0) {
            count += nested.count;
            parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(nested.body ?? "")}`);
            continue;
          }
        }
        if (!v.includes("{{") && isSecretPart(k, v, typed)) {
          const param = secretInputName(k, v, typed);
          registerInput(param);
          count++;
          parts.push(`${encodeURIComponent(k)}={{${param}}}`);
        } else {
          parts.push(
            `${encodeURIComponent(k)}=${/^\{\{[a-zA-Z0-9_:]+\}\}$/.test(v) ? v : encodeURIComponent(v)}`,
          );
        }
      }
      return { body: parts.join("&"), count };
    }
    // Raw text body fallback: redact key=value / key:value sensitive and PCI patterns
    const redacted = body.replace(
      /(\b[a-zA-Z_][a-zA-Z0-9_.\[\]-]{0,127}\s*[:=]\s*["']?)([^"'\s&,;{}[\]]+)/g,
      (full, prefix: string, val: string) => {
        const keyName = prefix.replace(/\s*[:=]\s*["']?$/, "").trim();
        if (isPaymentPciParamKey(keyName) || isPaymentCardText(val)) {
          count++;
          return "";
        }
        if (!val.includes("{{") && isSecretPart(keyName, val, typed)) {
          const param = secretInputName(keyName, val, typed);
          registerInput(param);
          count++;
          return `${prefix}{{${param}}}`;
        }
        return full;
      },
    );
    return { body: redacted, count };
  }
}

function scrubCredentialsFromHeaders(
  headers?: Record<string, string>,
  typed?: SecretParts,
): { headers: Record<string, string> | undefined; count: number } {
  if (!headers) return { headers: undefined, count: 0 };
  const clean: Record<string, string> = {};
  let count = 0;
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase().trim();
    if (isPageTokenHeader(k, v)) {
      clean[k] = v;
      continue;
    }
    if (
      FORBIDDEN_HEADERS.has(lower) ||
      isPaymentPciParamKey(k) ||
      isPaymentCardText(v) ||
      isSensitiveParamKey(k) ||
      (!v.includes("{{") && (isSensitiveSecretValue(v) || typed?.isSecret(k, v)))
    ) {
      count++;
      continue;
    }
    clean[k] = v;
  }
  return { headers: Object.keys(clean).length > 0 ? clean : undefined, count };
}

function scrubUrlFragment(
  rawFrag: string,
  registerInput: (name: string) => void,
  typed?: SecretParts,
): { fragment: string; count: number } {
  if (!rawFrag) return { fragment: "", count: 0 };
  const dec = decodeMultiSafe(rawFrag, 5).trim();
  if (isPaymentCardText(dec)) {
    return { fragment: "", count: 1 };
  }
  if ((dec.startsWith("{") && dec.endsWith("}")) || (dec.startsWith("[") && dec.endsWith("]"))) {
    const nested = scrubBodyCredentials(dec, registerInput, typed);
    if (nested.count > 0) return { fragment: "", count: nested.count };
  }
  if (rawFrag.includes("=") || dec.includes("=")) {
    const sourceStr = rawFrag.includes("=") ? rawFrag : dec;
    const kept: string[] = [];
    let count = 0;
    for (const part of sourceStr.split("&")) {
      if (!part) continue;
      const eq = part.indexOf("=");
      const fk = eq === -1 ? part : part.slice(0, eq);
      const fv = eq === -1 ? "" : part.slice(eq + 1);
      const decFk = decodeMultiSafe(fk, 5);
      const decFv = decodeMultiSafe(fv, 5).trim();
      if (isPaymentPciParamKey(decFk) || isPaymentCardText(decFv)) {
        count++;
        continue;
      }
      if (
        !fv.includes("{{") &&
        ((decFv.startsWith("{") && decFv.endsWith("}")) ||
          (decFv.startsWith("[") && decFv.endsWith("]")))
      ) {
        const nested = scrubBodyCredentials(decFv, registerInput, typed);
        if (nested.count > 0) {
          count += nested.count;
          if (nested.body && nested.body !== "{}" && nested.body !== "[]") {
            kept.push(`${fk}=${encodeURIComponent(nested.body)}`);
          }
          continue;
        }
      }
      if (!fv.includes("{{") && isSecretPart(decFk, decFv, typed)) {
        count++;
        continue;
      }
      kept.push(part);
    }
    if (count > 0) {
      return { fragment: kept.length > 0 ? `#${kept.join("&")}` : "", count };
    }
  }
  // Scrub path-like PCI fragments (e.g. #/cvv/781)
  if (dec.includes("/")) {
    const segs = dec.split("/");
    let changed = false;
    const next = segs.map((seg, i) => {
      if (!seg || seg.includes("{{")) return seg;
      const prev = i > 0 ? segs[i - 1] ?? "" : "";
      if ((isPaymentPciParamKey(prev) && seg.length >= 2) || isPaymentCardText(seg)) {
        changed = true;
        return "redacted";
      }
      return seg;
    });
    if (changed) {
      return { fragment: `#${next.join("/")}`, count: 1 };
    }
  }
  return { fragment: `#${rawFrag}`, count: 0 };
}

/** An address with an input in the place of everything that would not be saved. */
export const scrubAddress = (address: string): string => scrubCredentialsFromUrl(address, () => {}).urlTemplate;

function scrubCredentialsFromUrl(
  urlTemplate: string,
  registerInput: (name: string) => void,
  typed?: SecretParts,
): { urlTemplate: string; count: number } {
  let count = 0;
  const pathScrubbed = scrubUrlPathTokens(urlTemplate, typed);
  count += pathScrubbed.pciScrubbedCount;
  for (const p of pathScrubbed.scrubbed) {
    registerInput(p);
    count++;
  }
  const currentFull = pathScrubbed.urlTemplate;
  const hashIdx = currentFull.indexOf("#");
  const current = hashIdx === -1 ? currentFull : currentFull.slice(0, hashIdx);
  const rawFrag = hashIdx === -1 ? "" : currentFull.slice(hashIdx + 1);
  const fragRes = scrubUrlFragment(rawFrag, registerInput, typed);
  count += fragRes.count;

  const qIdx = current.indexOf("?");
  if (qIdx === -1) return { urlTemplate: `${current}${fragRes.fragment}`, count };

  const base = current.slice(0, qIdx);
  const rawQuery = current.slice(qIdx + 1);
  const kept: string[] = [];
  for (const part of rawQuery.split("&")) {
    if (!part) continue;
    const eqIdx = part.indexOf("=");
    const rawKey = eqIdx === -1 ? part : part.slice(0, eqIdx);
    const rawVal = eqIdx === -1 ? "" : part.slice(eqIdx + 1);
    const decodedKey = decodeMultiSafe(rawKey, 3);
    const decodedVal = decodeMultiSafe(rawVal, 3);
    if (isPaymentPciParamKey(decodedKey) || isPaymentCardText(decodedVal)) {
      count++;
      continue;
    }
    const trimDec = decodedVal.trim();
    if (
      !decodedVal.includes("{{") &&
      ((trimDec.startsWith("{") && trimDec.endsWith("}")) ||
        (trimDec.startsWith("[") && trimDec.endsWith("]")))
    ) {
      const nested = scrubBodyCredentials(trimDec, registerInput, typed);
      if (nested.count > 0) {
        count += nested.count;
        kept.push(`${rawKey}=${encodeURIComponent(nested.body ?? "")}`);
        continue;
      }
    }
    if (
      !decodedVal.includes("{{") &&
      (trimDec.startsWith("/") || trimDec.startsWith("?") || trimDec.startsWith("#") || /^https?:\/\//i.test(trimDec))
    ) {
      const nestedUrl = scrubCredentialsFromUrl(trimDec, registerInput, typed);
      if (nestedUrl.count > 0) {
        count += nestedUrl.count;
        kept.push(`${rawKey}=${encodeURIComponent(nestedUrl.urlTemplate)}`);
        continue;
      }
    }
    if (
      !decodedVal.includes("{{") &&
      isSecretPart(decodedKey, decodedVal, typed)
    ) {
      const param = secretInputName(decodedKey, decodedVal, typed);
      registerInput(param);
      count++;
      kept.push(`${rawKey}={{${param}}}`);
    } else {
      kept.push(part);
    }
  }
  return {
    urlTemplate: `${kept.length > 0 ? `${base}?${kept.join("&")}` : base}${fragRes.fragment}`,
    count,
  };
}

function scrubCredentialsFromQueryMap(
  qp: Record<string, string> | undefined,
  registerInput: (name: string) => void,
  typed?: SecretParts,
): { queryParams: Record<string, string> | undefined; count: number } {
  if (!qp) return { queryParams: undefined, count: 0 };
  let count = 0;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(qp)) {
    const decVal = decodeMultiSafe(v, 3);
    if (isPaymentPciParamKey(k) || isPaymentCardText(decVal)) {
      count++;
      continue;
    }
    const trimDec = decVal.trim();
    if (
      !v.includes("{{") &&
      ((trimDec.startsWith("{") && trimDec.endsWith("}")) ||
        (trimDec.startsWith("[") && trimDec.endsWith("]")))
    ) {
      const nested = scrubBodyCredentials(trimDec, registerInput, typed);
      if (nested.count > 0) {
        count += nested.count;
        out[k] = nested.body ?? "";
        continue;
      }
    }
    if (
      !v.includes("{{") &&
      (trimDec.startsWith("/") || trimDec.startsWith("?") || trimDec.startsWith("#") || /^https?:\/\//i.test(trimDec))
    ) {
      const nestedUrl = scrubCredentialsFromUrl(trimDec, registerInput, typed);
      if (nestedUrl.count > 0) {
        count += nestedUrl.count;
        out[k] = nestedUrl.urlTemplate;
        continue;
      }
    }
    if (!v.includes("{{") && isSecretPart(k, v, typed)) {
      const param = secretInputName(k, v, typed);
      registerInput(param);
      count++;
      out[k] = `{{${param}}}`;
    } else {
      out[k] = v;
    }
  }
  return { queryParams: Object.keys(out).length > 0 ? out : undefined, count };
}

/**
 * Strips plaintext query-string tokens, URL path tokens, JSON/GraphQL/form request-body tokens,
 * sensitive custom headers, and secret input defaults from ANY blueprint (private OR public)
 * so session secrets never rest in local blueprints or get uploaded via `pushPrivate` / `propose`.
 */
export function scrubBlueprintCredentials(bp: Blueprint, typed?: SecretParts): {
  blueprint: Blueprint;
  scrubbedCount: number;
} {
  let scrubbedCount = 0;
  const nextInputs: Blueprint["inputs"] = {};

  for (const [k, def] of Object.entries(bp.inputs)) {
    const defaultStr = typeof def.default === "string" ? def.default : undefined;
    const exampleStr = typeof def.example === "string" ? def.example : undefined;
    if (
      isPaymentPciParamKey(k) ||
      (defaultStr !== undefined && isPaymentCardText(defaultStr)) ||
      (exampleStr !== undefined && isPaymentCardText(exampleStr))
    ) {
      scrubbedCount++;
      continue;
    }
    const wasTyped = [def.default, def.example].some((v) => v !== undefined && typed?.isSecret("", String(v)));
    if (
      wasTyped ||
      isSensitiveParamKey(k) ||
      (defaultStr !== undefined && isSensitiveSecretValue(defaultStr)) ||
      (exampleStr !== undefined && isSensitiveSecretValue(exampleStr))
    ) {
      if (def.default !== undefined || def.example !== undefined) scrubbedCount++;
      const { default: _omitted, example: _omittedEx, ...rest } = def;
      nextInputs[k] = wasTyped ? { ...rest, required: true } : rest;
    } else {
      nextInputs[k] = { ...def };
    }
  }

  const registerSensitiveInput = (name: string) => {
    const existing = nextInputs[name];
    if (existing) {
      const { default: _omitted, ...rest } = existing;
      nextInputs[name] = { ...rest, required: true };
    } else {
      nextInputs[name] = {
        type: "string",
        required: true,
        description: `Runtime credential/token parameter (${name}); never stored in blueprints.`,
      };
    }
  };

  let nextTier1 = bp.tier1_http;
  if (nextTier1) {
    const urlRes = scrubCredentialsFromUrl(nextTier1.urlTemplate, registerSensitiveInput, typed);
    const qpRes = scrubCredentialsFromQueryMap(nextTier1.queryParams, registerSensitiveInput, typed);
    const hdrRes = scrubCredentialsFromHeaders(nextTier1.headers, typed);
    const bodyRes = scrubBodyCredentials(nextTier1.bodyTemplate, registerSensitiveInput, typed);
    scrubbedCount += urlRes.count + qpRes.count + hdrRes.count + bodyRes.count;

    const nextPreFlight = nextTier1.preFlight?.map((step) => {
      const sUrl = scrubCredentialsFromUrl(step.urlTemplate, registerSensitiveInput, typed);
      const sQp = scrubCredentialsFromQueryMap(step.queryParams, registerSensitiveInput, typed);
      const sHdr = scrubCredentialsFromHeaders(step.headers, typed);
      const sBody = scrubBodyCredentials(step.bodyTemplate, registerSensitiveInput, typed);
      scrubbedCount += sUrl.count + sQp.count + sHdr.count + sBody.count;
      return {
        ...step,
        urlTemplate: sUrl.urlTemplate,
        queryParams: sQp.queryParams,
        headers: sHdr.headers,
        bodyTemplate: sBody.body,
      };
    });

    const nextPostVerify = nextTier1.postActionVerify
      ? (() => {
          const pUrl = scrubCredentialsFromUrl(
            nextTier1.postActionVerify.urlTemplate,
            registerSensitiveInput,
            typed,
          );
          const pHdr = scrubCredentialsFromHeaders(nextTier1.postActionVerify.headers, typed);
          scrubbedCount += pUrl.count + pHdr.count;
          return {
            ...nextTier1.postActionVerify,
            urlTemplate: pUrl.urlTemplate,
            headers: pHdr.headers,
          };
        })()
      : undefined;

    const nextCheckoutHandoff = nextTier1.checkoutHandoffUrlTemplate
      ? (() => {
          const cUrl = scrubCredentialsFromUrl(
            nextTier1.checkoutHandoffUrlTemplate,
            registerSensitiveInput,
            typed,
          );
          scrubbedCount += cUrl.count;
          return cUrl.urlTemplate;
        })()
      : undefined;

    const scrubFieldUrlPrefixes = (
      fieldsMap: Record<string, FieldExtractRule>,
    ): Record<string, FieldExtractRule> => {
      let changed = false;
      const out: Record<string, FieldExtractRule> = {};
      for (const [fk, rule] of Object.entries(fieldsMap)) {
        if (!rule.urlPrefix) {
          out[fk] = rule;
          continue;
        }
        try {
          const parsed = new URL(rule.urlPrefix);
          const hadSecretParts =
            Boolean(parsed.username || parsed.password || parsed.search || parsed.hash);
          const pathScrub = scrubUrlPathTokens(`${parsed.origin}${parsed.pathname}`);
          const pathScrubTotal = pathScrub.scrubbed.length + pathScrub.pciScrubbedCount;
          if (hadSecretParts || pathScrubTotal > 0) {
            scrubbedCount += (hadSecretParts ? 1 : 0) + pathScrubTotal;
            changed = true;
            // Strip query/hash/userinfo/path-tokens down to sanitized origin only
            out[fk] = { ...rule, urlPrefix: parsed.origin };
          } else {
            out[fk] = rule;
          }
        } catch {
          if (isSensitiveSecretValue(rule.urlPrefix)) {
            scrubbedCount++;
            changed = true;
            const { urlPrefix: _drop, ...rest } = rule;
            out[fk] = rest;
          } else {
            out[fk] = rule;
          }
        }
      }
      return changed ? out : fieldsMap;
    };

    nextTier1 = {
      ...nextTier1,
      urlTemplate: urlRes.urlTemplate,
      queryParams: qpRes.queryParams,
      headers: hdrRes.headers ?? {},
      bodyTemplate: bodyRes.body,
      preFlight: nextPreFlight,
      postActionVerify: nextPostVerify,
      checkoutHandoffUrlTemplate: nextCheckoutHandoff,
      fields: scrubFieldUrlPrefixes(nextTier1.fields),
    };
  }

  let nextTier2 = bp.tier2_dom;
  if (nextTier2) {
    const scrubTier2FieldPrefixes = (
      fieldsMap: Record<string, FieldExtractRule>,
    ): Record<string, FieldExtractRule> => {
      const out: Record<string, FieldExtractRule> = {};
      for (const [fk, rule] of Object.entries(fieldsMap)) {
        if (!rule.urlPrefix) {
          out[fk] = rule;
          continue;
        }
        try {
          const parsed = new URL(rule.urlPrefix);
          const hadSecretParts =
            Boolean(parsed.username || parsed.password || parsed.search || parsed.hash);
          const pathScrub = scrubUrlPathTokens(`${parsed.origin}${parsed.pathname}`);
          const pathScrubTotal = pathScrub.scrubbed.length + pathScrub.pciScrubbedCount;
          if (hadSecretParts || pathScrubTotal > 0) {
            scrubbedCount += (hadSecretParts ? 1 : 0) + pathScrubTotal;
            out[fk] = { ...rule, urlPrefix: parsed.origin };
          } else {
            out[fk] = rule;
          }
        } catch {
          if (isSensitiveSecretValue(rule.urlPrefix)) {
            scrubbedCount++;
            const { urlPrefix: _drop, ...rest } = rule;
            out[fk] = rest;
          } else {
            out[fk] = rule;
          }
        }
      }
      return out;
    };
    const sent = nextTier2.request?.http;
    const inSent = (name: string) => void name;
    // A request that holds a secret of its own is not kept as a prediction. The steps do without it.
    const secretsIn = (r: Pick<NonNullable<typeof sent>, "urlTemplate" | "queryParams" | "bodyTemplate"> & { headers?: Record<string, string> }) =>
      scrubCredentialsFromUrl(r.urlTemplate, inSent, typed).count +
      scrubCredentialsFromQueryMap(r.queryParams, inSent, typed).count +
      scrubCredentialsFromHeaders(r.headers, typed).count +
      scrubBodyCredentials(r.bodyTemplate, inSent, typed).count;
    const isSentClean = !sent || [sent, ...(sent.preFlight ?? [])].every((r) => secretsIn(r) === 0);
    const isCheckClean = !nextTier2.check || scrubCredentialsFromUrl(nextTier2.check, inSent, typed).count === 0;
    // A line of the page can hold a key that was made just then.
    const isOpen = (line: string) => !line.split(/[\s"'<>()]+/).some((word) => word.length >= 8 && isSensitiveSecretValue(word));
    const shows = nextTier2.shows?.filter(isOpen);
    if (shows && shows.length < nextTier2.shows!.length) scrubbedCount++;
    nextTier2 = {
      ...nextTier2,
      ...(shows ? { shows: shows.length > 0 ? shows : [] } : {}),
      ...(isSentClean ? {} : { request: undefined }),
      ...(isCheckClean ? {} : { check: undefined }),
      fields: scrubTier2FieldPrefixes(nextTier2.fields),
      steps: nextTier2.steps
        .filter((step) => {
          if (
            (step.action === "fill" || step.action === "select") &&
            (isPaymentPciParamKey(step.selector) ||
              isPaymentCardText(step.valueTemplate))
          ) {
            scrubbedCount++;
            return false;
          }
          return true;
        })
        .map((step) => {
          if (step.action === "goto") {
            const gUrl = scrubCredentialsFromUrl(step.urlTemplate, registerSensitiveInput, typed);
            scrubbedCount += gUrl.count;
            return { ...step, urlTemplate: gUrl.urlTemplate };
          }
          if (
            (step.action === "fill" || step.action === "select") &&
            !step.valueTemplate.includes("{{") &&
            (isSensitiveSecretValue(step.valueTemplate) || typed?.isSecret("", step.valueTemplate))
          ) {
            registerSensitiveInput("secret_input");
            scrubbedCount++;
            return { ...step, valueTemplate: "{{secret_input}}" };
          }
          return step;
        }),
    };
  }

  let nextDescription = bp.description;
  if (nextDescription) {
    // Scrub embedded URL/path tokens or query tokens that may have been copied into description text
    const scrubbedDesc = nextDescription.replace(/\/[^\s)'"`]+/g, (pathMatch) => {
      const fakeUrl = `https://placeholder.local${pathMatch}`;
      const res = scrubCredentialsFromUrl(fakeUrl, () => {}, typed);
      if (res.count > 0) {
        scrubbedCount += res.count;
        return res.urlTemplate.replace(/^https:\/\/placeholder\.local/, "");
      }
      return pathMatch;
    });
    nextDescription = scrubbedDesc;
  }

  return {
    blueprint: {
      ...bp,
      description: nextDescription,
      inputs: nextInputs,
      tier1_http: nextTier1,
      tier2_dom: nextTier2,
    },
    scrubbedCount,
  };
}

/** The action without a password in plain text, as older versions could save one. The same object if it holds none. */
export function withoutPlainPassword(bp: Blueprint): Blueprint {
  const clean = scrubBlueprintCredentials(bp).blueprint;
  const asked = Object.entries(clean.inputs).filter(([name]) => namesPassword(name));
  return asked.some(([name, def]) => !bp.inputs[name] || Object.keys(def).length < Object.keys(bp.inputs[name]).length) ? clean : bp;
}

/**
 * Defense-in-depth Zero-PCI literal scrubber executed on BlueprintRegistry.save so raw PCI
 * defaults, query params, path segments, URL fragments, headers, body fields (including embedded JSON),
 * and browser DOM goto/fill literals can NEVER persist to disk, while preserving `{{placeholder}}`
 * template slots so runtime Zero-PCI guards still reject payment parameters when rendered.
 */
export function scrubBlueprintPaymentPci(bp: Blueprint): Blueprint {
  const noopRegister = () => {};
  const isPlaceholderOnly = (v: unknown): boolean =>
    typeof v === "string" && /^\{\{[^}]+\}\}$/.test(v.trim());
  const containsTemplatePlaceholder = (node: unknown, depth = 0): boolean => {
    if (depth > 20 || node === null || node === undefined) return false;
    if (typeof node === "string") return findTemplatePlaceholders(node).length > 0;
    if (Array.isArray(node)) {
      return node.some((el) => containsTemplatePlaceholder(el, depth + 1));
    }
    if (typeof node === "object") {
      return Object.values(node as Record<string, unknown>).some((el) =>
        containsTemplatePlaceholder(el, depth + 1),
      );
    }
    return false;
  };

  const extractPlaceholdersOnly = (raw: string): { cleaned: string; changed: boolean } | null => {
    const matches = findTemplatePlaceholders(raw);
    if (matches.length === 0) return null;
    const cleaned = matches.join("");
    return { cleaned, changed: cleaned !== raw.trim() };
  };
  const encodeUriComponentPreservingPlaceholders = (s: string): string =>
    encodeURIComponent(s).replace(/%7B%7B((?:(?!%7D%7D).)+?)%7D%7D/gi, (_m, inner: string) => {
      try {
        const decInner = decodeURIComponent(inner);
        return /^\s*(?:json:\s*)?[a-zA-Z0-9_.-]+\s*$/.test(decInner) ? `{{${decInner}}}` : _m;
      } catch {
        return _m;
      }
    });
  const looksLikeNestedUrl = (s: string): boolean =>
    s.startsWith("/") || s.startsWith("?") || s.startsWith("#") || /^https?:\/\//i.test(s);
  const normalizeEncodedPlaceholders = (raw: string): string =>
    raw.replace(/%7B%7B((?:(?!%7D%7D).)+?)%7D%7D/gi, (_m, inner: string) => {
      try {
        const decInner = decodeURIComponent(inner);
        return /^\s*(?:json:\s*)?[a-zA-Z0-9_.-]+\s*$/.test(decInner) ? `{{${decInner}}}` : _m;
      } catch {
        return _m;
      }
    });
  const extractBoundParamNames = (raw: string): string[] => {
    const names: string[] = [];
    const re = /\{\{\s*(?:json:\s*)?([a-zA-Z0-9_.-]+)\s*\}\}/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(raw)) !== null) {
      if (m[1]) names.push(m[1]);
    }
    return names;
  };
  /**
   * Parses JSON body templates that contain unquoted runtime placeholders (including adjacent
   * elements like `{"cvv":"781","tags":[{{a}},{{b}}]}`) by using a non-consuming lookahead on
   * trailing delimiters so adjacent unquoted placeholders never consume each other's commas.
   */
  const parseTemplateAwareJson = (
    raw: string,
  ): { parsed: unknown; restore: (serialized: string) => string } | null => {
    try {
      return { parsed: JSON.parse(raw) as unknown, restore: (s) => s };
    } catch {
      const trimmed = raw.trim();
      if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;
      const replacements: Array<{ sentinel: string; original: string }> = [];
      const quoted = trimmed
        .replace(/\{\{\s*json:\s*([^}]+?)\s*\}\}/g, (full, inner: string) => {
          const sentinel = `__WR_UQT_${replacements.length}__`;
          replacements.push({ sentinel, original: full });
          return JSON.stringify(`{{${inner.trim()}}}${sentinel}`);
        })
        .replace(/([:,\[]\s*)(\{\{\s*[^}]+?\s*\}\})(?=\s*[,}\]])/g, (_m, pre: string, tok: string) => {
          const sentinel = `__WR_UQT_${replacements.length}__`;
          replacements.push({ sentinel, original: tok });
          return `${pre}${JSON.stringify(`${tok}${sentinel}`)}`;
        });
      if (replacements.length === 0) return null;
      try {
        const parsed = JSON.parse(quoted) as unknown;
        return {
          parsed,
          restore: (serialized: string) => {
            let out = serialized;
            for (const { sentinel, original } of replacements) {
              const escSentinel = sentinel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
              out = out.replace(new RegExp(`"[^"]*${escSentinel}"`, "g"), original);
            }
            return out;
          },
        };
      } catch {
        return null;
      }
    }
  };
  // Collect ALL input parameter names referenced inside PCI/payment slots across HTTP + DOM steps
  const pciBoundInputNames = new Set<string>();
  const collectPciBoundFromBody = (body: string | undefined, depth = 0): void => {
    if (!body || depth > 4) return;
    const jsonRes = parseTemplateAwareJson(body);
    if (jsonRes) {
      const walk = (node: unknown, inPay = false): void => {
        if (typeof node === "string") {
          const cleanNode = node.replace(/__WR_UQT_\d+__/g, "");
          if (inPay) {
            for (const p of extractBoundParamNames(cleanNode)) pciBoundInputNames.add(p);
          }
          const dec = decodeMultiSafe(cleanNode, 5).trim();
          if ((dec.startsWith("{") && dec.endsWith("}")) || (dec.startsWith("[") && dec.endsWith("]"))) {
            collectPciBoundFromBody(dec, depth + 1);
          } else if (looksLikeNestedUrl(dec)) {
            collectPciBoundFromUrl(dec, depth + 1);
          }
          return;
        }
        if (Array.isArray(node)) {
          for (const el of node) walk(el, inPay);
          return;
        }
        if (node && typeof node === "object") {
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
            const nextPay = inPay || isPaymentPciParamKey(k) || PAYMENT_PARENT_KEY_RE.test(k.trim());
            walk(v, nextPay);
          }
        }
      };
      walk(jsonRes.parsed, false);
      return;
    }
    if (body.includes("=") && !body.includes("\n")) {
      for (const part of body.split("&")) {
        const eq = part.indexOf("=");
        if (eq === -1) continue;
        const dk = decodeMultiSafe(part.slice(0, eq), 5);
        const dv = decodeMultiSafe(part.slice(eq + 1), 5);
        if (isPaymentPciParamKey(dk) || PAYMENT_PARENT_KEY_RE.test(dk.trim())) {
          for (const p of extractBoundParamNames(dv)) pciBoundInputNames.add(p);
        }
        const tdv = dv.trim();
        if ((tdv.startsWith("{") && tdv.endsWith("}")) || (tdv.startsWith("[") && tdv.endsWith("]"))) {
          collectPciBoundFromBody(tdv, depth + 1);
        } else if (looksLikeNestedUrl(tdv)) {
          collectPciBoundFromUrl(tdv, depth + 1);
        }
      }
    }
  };
  const collectPciBoundFromUrl = (urlTpl: string | undefined, depth = 0): void => {
    if (!urlTpl || depth > 4) return;
    const hashIdx = urlTpl.indexOf("#");
    const noHash = hashIdx === -1 ? urlTpl : urlTpl.slice(0, hashIdx);
    const rawFrag = hashIdx === -1 ? "" : urlTpl.slice(hashIdx + 1);
    const qIdx = noHash.indexOf("?");
    const base = qIdx === -1 ? noHash : noHash.slice(0, qIdx);
    const rawQuery = qIdx === -1 ? "" : noHash.slice(qIdx + 1);
    const sm = base.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/]+)(.*)$/);
    const pathPart = sm ? (sm[2] || "") : base;
    if (pathPart.includes("/")) {
      const segs = pathPart.split("/");
      for (let i = 1; i < segs.length; i++) {
        const prev = decodeMultiSafe(segs[i - 1] ?? "", 3);
        const cur = decodeMultiSafe(segs[i] ?? "", 5);
        if (isPaymentPciParamKey(prev)) {
          for (const p of extractBoundParamNames(cur)) pciBoundInputNames.add(p);
        }
        const tCur = cur.trim();
        if ((tCur.startsWith("{") && tCur.endsWith("}")) || (tCur.startsWith("[") && tCur.endsWith("]"))) {
          collectPciBoundFromBody(tCur, depth + 1);
        } else if (looksLikeNestedUrl(tCur)) {
          collectPciBoundFromUrl(tCur, depth + 1);
        }
      }
    }
    for (const chunk of [rawQuery, rawFrag]) {
      if (!chunk) continue;
      const decChunk = decodeMultiSafe(chunk, 5).trim();
      if ((decChunk.startsWith("{") && decChunk.endsWith("}")) || (decChunk.startsWith("[") && decChunk.endsWith("]"))) {
        collectPciBoundFromBody(decChunk, depth + 1);
      }
      if (chunk.includes("=") || decChunk.includes("=")) {
        const src = chunk.includes("=") ? chunk : decChunk;
        for (const part of src.split("&")) {
          const eq = part.indexOf("=");
          if (eq === -1) continue;
          const dk = decodeMultiSafe(part.slice(0, eq), 5);
          const dv = decodeMultiSafe(part.slice(eq + 1), 5);
          if (isPaymentPciParamKey(dk) || PAYMENT_PARENT_KEY_RE.test(dk.trim())) {
            for (const p of extractBoundParamNames(dv)) pciBoundInputNames.add(p);
          }
          const tdv = dv.trim();
          if ((tdv.startsWith("{") && tdv.endsWith("}")) || (tdv.startsWith("[") && tdv.endsWith("]"))) {
            collectPciBoundFromBody(tdv, depth + 1);
          } else if (tdv.startsWith("/") || /^https?:\/\//i.test(tdv)) {
            collectPciBoundFromUrl(tdv, depth + 1);
          }
        }
      } else if (decChunk.includes("/")) {
        const segs = decChunk.split("/");
        for (let i = 1; i < segs.length; i++) {
          if (isPaymentPciParamKey(segs[i - 1] ?? "")) {
            for (const p of extractBoundParamNames(segs[i] ?? "")) pciBoundInputNames.add(p);
          }
        }
      }
    }
  };
  const collectPciBoundFromMap = (map: Record<string, string> | undefined, depth = 0): void => {
    if (!map || depth > 4) return;
    for (const [k, v] of Object.entries(map)) {
      const dv = decodeMultiSafe(v, 5);
      if (isPaymentPciParamKey(k) || PAYMENT_PARENT_KEY_RE.test(k.trim())) {
        for (const p of extractBoundParamNames(dv)) pciBoundInputNames.add(p);
      }
      const tdv = dv.trim();
      if ((tdv.startsWith("{") && tdv.endsWith("}")) || (tdv.startsWith("[") && tdv.endsWith("]"))) {
        collectPciBoundFromBody(tdv, depth + 1);
      } else if (tdv.startsWith("/") || /^https?:\/\//i.test(tdv)) {
        collectPciBoundFromUrl(tdv, depth + 1);
      }
    }
  };
  if (bp.tier1_http) {
    collectPciBoundFromUrl(bp.tier1_http.urlTemplate);
    collectPciBoundFromMap(bp.tier1_http.queryParams);
    collectPciBoundFromMap(bp.tier1_http.headers);
    collectPciBoundFromBody(bp.tier1_http.bodyTemplate);
    for (const pf of bp.tier1_http.preFlight ?? []) {
      collectPciBoundFromUrl(pf.urlTemplate);
      collectPciBoundFromMap(pf.queryParams);
      collectPciBoundFromMap(pf.headers);
      collectPciBoundFromBody(pf.bodyTemplate);
    }
    if (bp.tier1_http.postActionVerify) {
      collectPciBoundFromUrl(bp.tier1_http.postActionVerify.urlTemplate);
      collectPciBoundFromMap(bp.tier1_http.postActionVerify.headers);
    }
    collectPciBoundFromUrl(bp.tier1_http.checkoutHandoffUrlTemplate);
  }
  if (bp.tier2_dom) {
    for (const st of bp.tier2_dom.steps) {
      if (st.action === "goto") {
        collectPciBoundFromUrl(st.urlTemplate);
      } else if (st.action === "fill" || st.action === "select") {
        if (isPaymentPciParamKey(st.selector)) {
          for (const p of extractBoundParamNames(st.valueTemplate)) pciBoundInputNames.add(p);
        }
        const tdv = decodeMultiSafe(st.valueTemplate, 5).trim();
        if ((tdv.startsWith("{") && tdv.endsWith("}")) || (tdv.startsWith("[") && tdv.endsWith("]"))) {
          collectPciBoundFromBody(tdv);
        }
      }
    }
  }

  // Transitive fixed-point propagation: if a PCI-bound input's default/example references {{other}},
  // mark `other` as PCI-bound too (up to 4 hops)
  for (let hop = 0; hop < 4; hop++) {
    const before = pciBoundInputNames.size;
    for (const [k, def] of Object.entries(bp.inputs)) {
      if (!pciBoundInputNames.has(k) && !isPaymentPciParamKey(k)) continue;
      if (def.default !== undefined) {
        for (const p of extractBoundParamNames(decodeMultiSafe(String(def.default), 5))) {
          pciBoundInputNames.add(p);
        }
      }
      if (def.example !== undefined) {
        for (const p of extractBoundParamNames(decodeMultiSafe(String(def.example), 5))) {
          pciBoundInputNames.add(p);
        }
      }
    }
    if (pciBoundInputNames.size === before) break;
  }

  const stripPciFromBody = (body: string | undefined, depth = 0): string | undefined => {
    if (!body || depth > 4) return body;
    const jsonTpl = parseTemplateAwareJson(body);
    if (jsonTpl) {
      const parsed = jsonTpl.parsed;
      let hadPci = false;
      const walk = (node: unknown, inPay = false): unknown => {
        if (Array.isArray(node)) {
          const outArr: unknown[] = [];
          for (const el of node) {
            if (typeof el === "string" && /__WR_UQT_\d+__/.test(el)) {
              outArr.push(el);
              continue;
            }
            if (isPlaceholderOnly(el)) {
              outArr.push(el);
              continue;
            }
            if (inPay) {
              if (typeof el === "string") {
                const elDec = decodeMultiSafe(el, 5);
                const ph = extractPlaceholdersOnly(elDec);
                if (ph) {
                  if (ph.changed || el !== elDec) hadPci = true;
                  outArr.push(ph.cleaned);
                  continue;
                }
                if (isPaymentCardText(elDec) || /\d{2,}/.test(elDec)) {
                  hadPci = true;
                  continue;
                }
                outArr.push(el);
                continue;
              }
              if (typeof el === "number") {
                hadPci = true;
                continue;
              }
              const walkedEl = walk(el, true);
              if (containsTemplatePlaceholder(walkedEl)) {
                outArr.push(walkedEl);
              } else {
                hadPci = true;
              }
              continue;
            }
            if (typeof el === "string" && !isPlaceholderOnly(el)) {
              const dec = decodeMultiSafe(el, 5);
              if (isPaymentCardText(dec)) {
                hadPci = true;
                const ph = extractPlaceholdersOnly(dec);
                if (ph) outArr.push(ph.cleaned);
                continue;
              }
              const tDec = dec.trim();
              if (
                (tDec.startsWith("{") && tDec.endsWith("}")) ||
                (tDec.startsWith("[") && tDec.endsWith("]"))
              ) {
                const cleanedNested = stripPciFromBody(tDec, depth + 1);
                if (cleanedNested !== tDec) {
                  hadPci = true;
                  outArr.push(cleanedNested ?? "");
                  continue;
                }
              } else if (looksLikeNestedUrl(tDec)) {
                const cleanedNestedUrl = stripPciFromUrl(tDec);
                if (cleanedNestedUrl !== tDec) {
                  hadPci = true;
                  outArr.push(cleanedNestedUrl);
                  continue;
                }
              }
            }
            outArr.push(walk(el, false));
          }
          return outArr;
        }
        if (node && typeof node === "object") {
          const out: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
            const keyIsPci = isPaymentPciParamKey(k);
            const nextPay = inPay || keyIsPci || PAYMENT_PARENT_KEY_RE.test(k.trim());
            const vStr = typeof v === "string" ? v : undefined;
            if (vStr !== undefined && /__WR_UQT_\d+__/.test(vStr)) {
              out[k] = vStr;
              continue;
            }
            const vDec = vStr !== undefined ? decodeMultiSafe(vStr, 5) : undefined;
            if (isPlaceholderOnly(v)) {
              out[k] = v;
              continue;
            }
            if (keyIsPci) {
              if (vStr !== undefined) {
                const ph = extractPlaceholdersOnly(vDec ?? vStr);
                if (ph) {
                  if (ph.changed || vStr !== vDec) hadPci = true;
                  out[k] = ph.cleaned;
                  continue;
                }
              }
              if (Array.isArray(v)) {
                const cleanedArr = walk(v, true) as unknown[];
                if (cleanedArr.length > 0 && containsTemplatePlaceholder(cleanedArr)) {
                  out[k] = cleanedArr;
                  continue;
                }
                hadPci = true;
                continue;
              }
              if (v && typeof v === "object") {
                const cleanedObj = walk(v, true);
                if (containsTemplatePlaceholder(cleanedObj)) {
                  out[k] = cleanedObj;
                  continue;
                }
                hadPci = true;
                continue;
              }
              hadPci = true;
              continue;
            }
            if (vDec !== undefined && isPaymentCardText(vDec)) {
              hadPci = true;
              const ph = extractPlaceholdersOnly(vDec);
              if (ph) out[k] = ph.cleaned;
              continue;
            }
            if (inPay && (typeof v === "string" || typeof v === "number") && /\d{2,}/.test(String(v))) {
              if (typeof v === "string") {
                const ph = extractPlaceholdersOnly(vDec ?? v);
                if (ph) {
                  if (ph.changed || v !== vDec) hadPci = true;
                  out[k] = ph.cleaned;
                  continue;
                }
              }
              hadPci = true;
              continue;
            }
            if (
              vDec !== undefined &&
              ((vDec.trim().startsWith("{") && vDec.trim().endsWith("}")) ||
                (vDec.trim().startsWith("[") && vDec.trim().endsWith("]")))
            ) {
              const cleanedNested = stripPciFromBody(vDec.trim(), depth + 1);
              if (cleanedNested !== vDec.trim()) {
                hadPci = true;
                out[k] = cleanedNested;
                continue;
              }
            } else if (vDec !== undefined && looksLikeNestedUrl(vDec.trim())) {
              const cleanedNestedUrl = stripPciFromUrl(vDec.trim());
              if (cleanedNestedUrl !== vDec.trim()) {
                hadPci = true;
                out[k] = cleanedNestedUrl;
                continue;
              }
            }
            out[k] = walk(v, nextPay);
          }
          return out;
        }
        if (typeof node === "string" && !isPlaceholderOnly(node)) {
          const dec = decodeMultiSafe(node, 5);
          if (isPaymentCardText(dec)) {
            hadPci = true;
            const ph = extractPlaceholdersOnly(dec);
            return ph ? ph.cleaned : "";
          }
        }
        return node;
      };
      const cleaned = walk(parsed);
      return hadPci ? jsonTpl.restore(JSON.stringify(cleaned)) : body;
    }
    if (body.includes("=") && !body.includes("\n")) {
      const params = new URLSearchParams(body);
      let hadPci = false;
      const parts: string[] = [];
      for (const [k, v] of params.entries()) {
        if (isPlaceholderOnly(v)) {
          parts.push(`${encodeURIComponent(k)}=${v}`);
          continue;
        }
        const dec = decodeMultiSafe(v, 5);
        if (isPaymentPciParamKey(k) || isPaymentCardText(dec)) {
          const ph = extractPlaceholdersOnly(dec);
          if (ph) {
            if (ph.changed || v !== dec) hadPci = true;
            parts.push(`${encodeURIComponent(k)}=${ph.cleaned}`);
            continue;
          }
          hadPci = true;
          continue;
        }
        if (
          (dec.trim().startsWith("{") && dec.trim().endsWith("}")) ||
          (dec.trim().startsWith("[") && dec.trim().endsWith("]"))
        ) {
          const cleanedNested = stripPciFromBody(dec.trim(), depth + 1);
          if (cleanedNested !== dec.trim()) {
            hadPci = true;
            parts.push(
              `${encodeURIComponent(k)}=${encodeUriComponentPreservingPlaceholders(cleanedNested ?? "")}`,
            );
            continue;
          }
          const normV = normalizeEncodedPlaceholders(v);
          if (normV !== v) {
            hadPci = true;
            parts.push(`${encodeURIComponent(k)}=${normV}`);
            continue;
          }
        } else if (looksLikeNestedUrl(dec.trim())) {
          const cleanedNestedUrl = stripPciFromUrl(dec.trim());
          if (cleanedNestedUrl !== dec.trim()) {
            hadPci = true;
            parts.push(
              `${encodeURIComponent(k)}=${encodeUriComponentPreservingPlaceholders(cleanedNestedUrl)}`,
            );
            continue;
          }
        }
        parts.push(
          `${encodeURIComponent(k)}=${/^\{\{[a-zA-Z0-9_:]+\}\}$/.test(v) ? v : encodeUriComponentPreservingPlaceholders(v)}`,
        );
      }
      return hadPci ? parts.join("&") : body;
    }
    const res = scrubBodyCredentials(body, noopRegister);
    return res.count > 0 && /cvv|cvc|csc|card|pan|iban|ssn|\d{13,19}/i.test(body)
      ? res.body
      : body;
  };

  const stripPciFromFragment = (rawFrag: string): string => {
    if (!rawFrag) return "";
    const dec = decodeMultiSafe(rawFrag, 5).trim();
    if (isPaymentCardText(dec)) {
      const ph = extractPlaceholdersOnly(dec);
      return ph ? `#${ph.cleaned}` : "";
    }
    if ((dec.startsWith("{") && dec.endsWith("}")) || (dec.startsWith("[") && dec.endsWith("]"))) {
      const cleaned = stripPciFromBody(dec);
      if (cleaned !== dec) {
        return cleaned && cleaned !== "{}" && cleaned !== "[]"
          ? `#${encodeUriComponentPreservingPlaceholders(cleaned)}`
          : "";
      }
      return `#${normalizeEncodedPlaceholders(rawFrag)}`;
    }
    if (rawFrag.includes("=") || dec.includes("=")) {
      const sourceStr = rawFrag.includes("=") ? rawFrag : dec;
      const kept: string[] = [];
      let changed = false;
      for (const part of sourceStr.split("&")) {
        if (!part) continue;
        const eq = part.indexOf("=");
        const rk = eq === -1 ? part : part.slice(0, eq);
        const rv = eq === -1 ? "" : part.slice(eq + 1);
        const dk = decodeMultiSafe(rk, 5);
        const dv = decodeMultiSafe(rv, 5);
        // Preserve pure {{placeholder}} slots (e.g. #cvv={{x}}) and normalize %7B%7Bx%7D%7D -> {{x}}
        if (isPlaceholderOnly(rv) || isPlaceholderOnly(dv)) {
          const normPart = eq === -1 ? normalizeEncodedPlaceholders(part) : `${rk}=${normalizeEncodedPlaceholders(rv)}`;
          if (normPart !== part) changed = true;
          kept.push(normPart);
          continue;
        }
        if (isPaymentPciParamKey(dk) || isPaymentCardText(dv)) {
          // Strip ALL raw prefix/suffix/infix PCI literals (e.g. #cvv=781{{x}} -> #cvv={{x}}) while preserving {{x}}!
          const ph = extractPlaceholdersOnly(dv);
          if (ph) {
            changed = true;
            kept.push(`${rk}=${ph.cleaned}`);
            continue;
          }
          changed = true;
          continue;
        }
        const tdv = dv.trim();
        if ((tdv.startsWith("{") && tdv.endsWith("}")) || (tdv.startsWith("[") && tdv.endsWith("]"))) {
          const cleanedNested = stripPciFromBody(tdv);
          if (cleanedNested !== tdv) {
            changed = true;
            if (cleanedNested && cleanedNested !== "{}" && cleanedNested !== "[]") {
              kept.push(`${rk}=${encodeUriComponentPreservingPlaceholders(cleanedNested)}`);
            }
            continue;
          }
          // Normalize percent-encoded pure placeholders (%7B%7Bx%7D%7D -> {{x}}) even when no raw literal was stripped
          const normRv = normalizeEncodedPlaceholders(rv);
          if (normRv !== rv) {
            changed = true;
            kept.push(`${rk}=${normRv}`);
            continue;
          }
        } else if (looksLikeNestedUrl(tdv)) {
          const cleanedNestedUrl = stripPciFromUrl(tdv);
          if (cleanedNestedUrl !== tdv) {
            changed = true;
            kept.push(`${rk}=${encodeUriComponentPreservingPlaceholders(cleanedNestedUrl)}`);
            continue;
          }
          const normRv = normalizeEncodedPlaceholders(rv);
          if (normRv !== rv) {
            changed = true;
            kept.push(`${rk}=${normRv}`);
            continue;
          }
        }
        kept.push(part);
      }
      if (changed) {
        return kept.length > 0 ? `#${kept.join("&")}` : "";
      }
      return `#${normalizeEncodedPlaceholders(rawFrag)}`;
    }
    if (dec.includes("/")) {
      const segs = dec.split("/");
      let changed = false;
      const next = segs.map((seg, i) => {
        if (!seg || isPlaceholderOnly(seg)) return seg;
        const decSeg = decodeMultiSafe(seg, 5);
        if (isPlaceholderOnly(decSeg)) {
          const normSeg = normalizeEncodedPlaceholders(seg);
          if (normSeg !== seg) changed = true;
          return normSeg;
        }
        const prev = i > 0 ? decodeMultiSafe(segs[i - 1] ?? "", 2) : "";
        if ((isPaymentPciParamKey(prev) && decSeg.length >= 2) || isPaymentCardText(decSeg)) {
          changed = true;
          const ph = extractPlaceholdersOnly(decSeg);
          return ph ? ph.cleaned : "redacted";
        }
        const tDec = decSeg.trim();
        if (
          (tDec.startsWith("{") && tDec.endsWith("}")) ||
          (tDec.startsWith("[") && tDec.endsWith("]"))
        ) {
          const cleanedNested = stripPciFromBody(tDec);
          if (cleanedNested !== tDec) {
            changed = true;
            return cleanedNested && cleanedNested !== "{}" && cleanedNested !== "[]"
              ? encodeUriComponentPreservingPlaceholders(cleanedNested)
              : "redacted";
          }
          const normSeg = normalizeEncodedPlaceholders(seg);
          if (normSeg !== seg) changed = true;
          return normSeg;
        }
        return seg;
      });
      if (changed) return `#${next.join("/")}`;
    }
    return `#${normalizeEncodedPlaceholders(rawFrag)}`;
  };

  const stripPciFromUrl = (urlTemplate: string): string => {
    const hashIdx = urlTemplate.indexOf("#");
    const noHash = hashIdx === -1 ? urlTemplate : urlTemplate.slice(0, hashIdx);
    const rawFrag = hashIdx === -1 ? "" : urlTemplate.slice(hashIdx + 1);
    const cleanedFrag = stripPciFromFragment(rawFrag);
    const qIdx = noHash.indexOf("?");
    const base = qIdx === -1 ? noHash : noHash.slice(0, qIdx);
    const scrubbedBase = (() => {
      const m = base.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/]+)(.*)$/);
      const originPart = m ? m[1]! : "";
      const pathPart = m ? (m[2] || "") : base;
      if (!pathPart || pathPart === "/" || !pathPart.includes("/")) return base;
      const segs = pathPart.split("/");
      const next = segs.map((seg, i) => {
        if (!seg || isPlaceholderOnly(seg)) return seg;
        const dec = decodeMultiSafe(seg, 5);
        if (isPlaceholderOnly(dec)) return normalizeEncodedPlaceholders(seg);
        const prev = i > 0 ? decodeMultiSafe(segs[i - 1] ?? "", 2) : "";
        if ((isPaymentPciParamKey(prev) && dec.length >= 2) || isPaymentCardText(dec)) {
          const ph = extractPlaceholdersOnly(dec);
          return ph ? ph.cleaned : "redacted";
        }
        const tDec = dec.trim();
        if (
          (tDec.startsWith("{") && tDec.endsWith("}")) ||
          (tDec.startsWith("[") && tDec.endsWith("]"))
        ) {
          const cleanedNested = stripPciFromBody(tDec);
          if (cleanedNested !== tDec) {
            return cleanedNested && cleanedNested !== "{}" && cleanedNested !== "[]"
              ? encodeUriComponentPreservingPlaceholders(cleanedNested)
              : "redacted";
          }
          return normalizeEncodedPlaceholders(seg);
        }
        if (looksLikeNestedUrl(tDec)) {
          const cleanedNestedUrl = stripPciFromUrl(tDec);
          if (cleanedNestedUrl !== tDec) {
            return encodeUriComponentPreservingPlaceholders(cleanedNestedUrl);
          }
          return normalizeEncodedPlaceholders(seg);
        }
        return normalizeEncodedPlaceholders(seg);
      });
      return `${originPart}${next.join("/")}`;
    })();
    if (qIdx === -1) return `${scrubbedBase}${cleanedFrag}`;
    const kept: string[] = [];
    for (const part of noHash.slice(qIdx + 1).split("&")) {
      if (!part) continue;
      const eq = part.indexOf("=");
      const rk = eq === -1 ? part : part.slice(0, eq);
      const rv = eq === -1 ? "" : part.slice(eq + 1);
      const dk = decodeMultiSafe(rk, 5);
      const dv = decodeMultiSafe(rv, 5);
      if (isPlaceholderOnly(rv) || isPlaceholderOnly(dv)) {
        kept.push(eq === -1 ? normalizeEncodedPlaceholders(part) : `${rk}=${normalizeEncodedPlaceholders(rv)}`);
        continue;
      }
      if (isPaymentPciParamKey(dk) || isPaymentCardText(dv)) {
        const ph = extractPlaceholdersOnly(dv);
        if (ph) {
          kept.push(`${rk}=${ph.cleaned}`);
          continue;
        }
        continue;
      }
      const tdv = dv.trim();
      if ((tdv.startsWith("{") && tdv.endsWith("}")) || (tdv.startsWith("[") && tdv.endsWith("]"))) {
        const cleanedNested = stripPciFromBody(tdv);
        if (cleanedNested !== tdv) {
          kept.push(`${rk}=${encodeUriComponentPreservingPlaceholders(cleanedNested ?? "")}`);
          continue;
        }
        // Normalize percent-encoded pure placeholders (%7B%7Bx%7D%7D -> {{x}}) even when no raw literal was stripped
        const normRv = normalizeEncodedPlaceholders(rv);
        if (normRv !== rv) {
          kept.push(`${rk}=${normRv}`);
          continue;
        }
      } else if (looksLikeNestedUrl(tdv)) {
        const cleanedNestedUrl = stripPciFromUrl(tdv);
        if (cleanedNestedUrl !== tdv) {
          kept.push(`${rk}=${encodeUriComponentPreservingPlaceholders(cleanedNestedUrl)}`);
          continue;
        }
        const normRv = normalizeEncodedPlaceholders(rv);
        if (normRv !== rv) {
          kept.push(`${rk}=${normRv}`);
          continue;
        }
      }
      kept.push(part);
    }
    return `${kept.length > 0 ? `${scrubbedBase}?${kept.join("&")}` : scrubbedBase}${cleanedFrag}`;
  };

  const sanitizeInputScalar = (
    rawVal: string | number | boolean,
    isBoundToPci: boolean,
  ): { keep: boolean; value?: string | number | boolean } => {
    const rawStr = String(rawVal);
    if (isBoundToPci) {
      if (isPlaceholderOnly(rawStr)) return { keep: true, value: rawStr };
      const dec = decodeMultiSafe(rawStr, 5);
      const ph = extractPlaceholdersOnly(dec);
      if (ph) return { keep: true, value: ph.cleaned };
      // Bound to a PCI slot with raw literal only (e.g. "781") -> drop default/example completely
      return { keep: false };
    }
    const dec = decodeMultiSafe(rawStr, 5).trim();
    if (isPaymentCardText(rawStr) || isPaymentCardText(dec)) {
      const ph = extractPlaceholdersOnly(dec);
      return ph ? { keep: true, value: ph.cleaned } : { keep: false };
    }
    const bodyCleaned = stripPciFromBody(dec);
    if (bodyCleaned !== dec) {
      if (bodyCleaned && findTemplatePlaceholders(bodyCleaned).length > 0) {
        return {
          keep: true,
          value: rawStr !== dec && rawStr.includes("%")
            ? encodeUriComponentPreservingPlaceholders(bodyCleaned)
            : bodyCleaned,
        };
      }
      return { keep: false };
    }
    if (/^https?:\/\//i.test(dec) || dec.includes("#") || dec.includes("/")) {
      const urlCleaned = stripPciFromUrl(dec);
      if (urlCleaned !== dec) {
        if (urlCleaned && findTemplatePlaceholders(urlCleaned).length > 0) {
          return { keep: true, value: urlCleaned };
        }
        return { keep: false };
      }
    }
    return { keep: true, value: rawVal };
  };

  const nextInputs: Blueprint["inputs"] = {};
  for (const [k, def] of Object.entries(bp.inputs)) {
    const keyIsPci = isPaymentPciParamKey(k);
    if (keyIsPci) {
      continue;
    }
    const isBound = pciBoundInputNames.has(k);
    const nextDef = { ...def };
    if (nextDef.default !== undefined) {
      const res = sanitizeInputScalar(nextDef.default, isBound);
      if (!res.keep) delete nextDef.default;
      else nextDef.default = res.value;
    }
    if (nextDef.example !== undefined) {
      const res = sanitizeInputScalar(nextDef.example, isBound);
      if (!res.keep) delete nextDef.example;
      else nextDef.example = res.value;
    }
    nextInputs[k] = nextDef;
  }

  const stripPciFromQueryMap = (
    qp: Record<string, string> | undefined,
  ): Record<string, string> | undefined => {
    if (!qp) return undefined;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(qp)) {
      if (isPlaceholderOnly(v)) {
        out[k] = v;
        continue;
      }
      const dv = decodeMultiSafe(v, 5);
      if (isPlaceholderOnly(dv)) {
        out[k] = normalizeEncodedPlaceholders(v);
        continue;
      }
      if (isPaymentPciParamKey(k) || isPaymentCardText(dv)) {
        const ph = extractPlaceholdersOnly(dv);
        if (ph) out[k] = ph.cleaned;
        continue;
      }
      const tdv = dv.trim();
      if ((tdv.startsWith("{") && tdv.endsWith("}")) || (tdv.startsWith("[") && tdv.endsWith("]"))) {
        const cleanedNested = stripPciFromBody(tdv);
        if (cleanedNested && cleanedNested !== tdv) {
          out[k] = cleanedNested;
        } else {
          out[k] = normalizeEncodedPlaceholders(v);
        }
        continue;
      }
      if (looksLikeNestedUrl(tdv)) {
        const cleanedNestedUrl = stripPciFromUrl(tdv);
        if (cleanedNestedUrl !== tdv) {
          out[k] = cleanedNestedUrl;
          continue;
        }
        out[k] = normalizeEncodedPlaceholders(v);
        continue;
      }
      out[k] = normalizeEncodedPlaceholders(v);
    }
    return Object.keys(out).length > 0 ? out : undefined;
  };

  const stripPciFromHeaders = (
    headers: Record<string, string> | undefined,
  ): Record<string, string> | undefined => {
    if (!headers) return undefined;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      if (isPlaceholderOnly(v)) {
        out[k] = v;
        continue;
      }
      const dv = decodeMultiSafe(v, 5);
      if (isPlaceholderOnly(dv)) {
        out[k] = normalizeEncodedPlaceholders(v);
        continue;
      }
      if (isPaymentPciParamKey(k) || isPaymentCardText(dv)) {
        const ph = extractPlaceholdersOnly(dv);
        if (ph) out[k] = ph.cleaned;
        continue;
      }
      const tdv = dv.trim();
      if ((tdv.startsWith("{") && tdv.endsWith("}")) || (tdv.startsWith("[") && tdv.endsWith("]"))) {
        const cleanedNested = stripPciFromBody(tdv);
        if (cleanedNested !== tdv) {
          out[k] = cleanedNested ?? "";
          continue;
        }
      }
      if (looksLikeNestedUrl(tdv)) {
        const cleanedNestedUrl = stripPciFromUrl(tdv);
        if (cleanedNestedUrl !== tdv) {
          out[k] = cleanedNestedUrl;
          continue;
        }
      }
      out[k] = normalizeEncodedPlaceholders(v);
    }
    return Object.keys(out).length > 0 ? out : undefined;
  };

  let nextTier1 = bp.tier1_http;
  if (nextTier1) {
    nextTier1 = {
      ...nextTier1,
      urlTemplate: stripPciFromUrl(nextTier1.urlTemplate),
      queryParams: stripPciFromQueryMap(nextTier1.queryParams),
      headers: stripPciFromHeaders(nextTier1.headers) ?? {},
      bodyTemplate: stripPciFromBody(nextTier1.bodyTemplate),
      preFlight: nextTier1.preFlight?.map((s) => ({
        ...s,
        urlTemplate: stripPciFromUrl(s.urlTemplate),
        queryParams: stripPciFromQueryMap(s.queryParams),
        headers: stripPciFromHeaders(s.headers),
        bodyTemplate: stripPciFromBody(s.bodyTemplate),
      })),
      postActionVerify: nextTier1.postActionVerify
        ? {
            ...nextTier1.postActionVerify,
            urlTemplate: stripPciFromUrl(nextTier1.postActionVerify.urlTemplate),
            headers: stripPciFromHeaders(nextTier1.postActionVerify.headers),
          }
        : undefined,
      checkoutHandoffUrlTemplate: nextTier1.checkoutHandoffUrlTemplate
        ? stripPciFromUrl(nextTier1.checkoutHandoffUrlTemplate)
        : undefined,
    };
  }

  let nextTier2 = bp.tier2_dom;
  if (nextTier2) {
    nextTier2 = {
      ...nextTier2,
      steps: nextTier2.steps
        .map((s) => {
          if (s.action === "goto") {
            return { ...s, urlTemplate: stripPciFromUrl(s.urlTemplate) };
          }
          if ((s.action === "fill" || s.action === "select") && !isPlaceholderOnly(s.valueTemplate)) {
            const dec = decodeMultiSafe(s.valueTemplate, 5);
            if (isPaymentPciParamKey(s.selector) || isPaymentCardText(dec)) {
              const ph = extractPlaceholdersOnly(dec);
              if (ph) {
                return { ...s, valueTemplate: ph.cleaned };
              }
              return null;
            }
            const tDec = dec.trim();
            if ((tDec.startsWith("{") && tDec.endsWith("}")) || (tDec.startsWith("[") && tDec.endsWith("]"))) {
              const cleaned = stripPciFromBody(tDec);
              if (cleaned !== tDec) {
                return { ...s, valueTemplate: cleaned ?? "" };
              }
            }
          }
          return s;
        })
        .filter((s): s is NonNullable<typeof s> => s !== null),
    };
  }

  return {
    ...bp,
    inputs: nextInputs,
    tier1_http: nextTier1,
    tier2_dom: nextTier2,
  };
}

/**
 * Scrubs raw payment/PCI literals from a standalone URL (path, query, fragment, nested URLs,
 * and embedded JSON) on ingest so zero raw PCI values are retained in memory.
 */
export function scrubUrlPaymentPci(rawUrl: string): string {
  if (!rawUrl) return rawUrl;
  const scrubbed = scrubBlueprintPaymentPci({
    id: "scrub.local/url",
    domain: "scrub.local",
    intent: "url",
    actionKind: "read",
    visibility: "private",
    description: "",
    version: 1,
    updatedAt: "2026-01-01T00:00:00.000Z",
    source: "learned",
    inputs: {},
    outputContract: { minItems: 1, requiredFields: ["title"], minFieldCoverage: 0.7 },
    telemetry: {
      runs: 0,
      tier1Hits: 0,
      tier2Fallbacks: 0,
      heals: 0,
      avgTier1Ms: 0,
      preferredMode: "direct",
      directFailStreak: 0,
    },
    tier1_http: {
      method: "GET",
      urlTemplate: rawUrl,
      impersonate: "none",
      responseType: "json",
      fields: { title: { path: "title", transform: "trim", regexGroup: 1 } },
      blockIndicators: [],
    },
  });
  return scrubbed.tier1_http?.urlTemplate ?? rawUrl;
}

/**
 * Scrubs raw payment/PCI literals from a standalone request body (JSON, form-urlencoded,
 * nested JSON, or nested URLs) on ingest so zero raw PCI values are retained in memory.
 */
export function scrubBodyPaymentPci(rawBody: string | undefined): string | undefined {
  if (!rawBody) return rawBody;
  const scrubbed = scrubBlueprintPaymentPci({
    id: "scrub.local/body",
    domain: "scrub.local",
    intent: "body",
    actionKind: "read",
    visibility: "private",
    description: "",
    version: 1,
    updatedAt: "2026-01-01T00:00:00.000Z",
    source: "learned",
    inputs: {},
    outputContract: { minItems: 1, requiredFields: ["title"], minFieldCoverage: 0.7 },
    telemetry: {
      runs: 0,
      tier1Hits: 0,
      tier2Fallbacks: 0,
      heals: 0,
      avgTier1Ms: 0,
      preferredMode: "direct",
      directFailStreak: 0,
    },
    tier1_http: {
      method: "POST",
      urlTemplate: "https://scrub.local/",
      bodyTemplate: rawBody,
      impersonate: "none",
      responseType: "json",
      fields: { title: { path: "title", transform: "trim", regexGroup: 1 } },
      blockIndicators: [],
    },
  });
  return scrubbed.tier1_http?.bodyTemplate;
}

/**
 * Scrubs raw payment/PCI literals (PCI keys, PANs, nested JSON, nested URLs/paths, and
 * form-like query strings) from a parsed JSON response value on ingest so recorder memory
 * never retains reflected payment literals.
 */
export function scrubJsonValuePaymentPci(rawValue: unknown): unknown {
  if (rawValue === null || rawValue === undefined) return rawValue;
  try {
    const serialized = JSON.stringify(rawValue);
    if (!serialized) return rawValue;
    const cleaned = scrubBodyPaymentPci(serialized);
    if (!cleaned || cleaned === serialized) return rawValue;
    return JSON.parse(cleaned) as unknown;
  } catch {
    return rawValue;
  }
}

/**
 * Generates strictly synthetic structural proof items satisfying `bp.outputContract`
 * so anonymous public schema proposals never transmit real scraped user/page data.
 */
export function buildSanitizedProofSampleItems(
  bp: Blueprint,
): Array<Record<string, string | number>> {
  const reqFields =
    bp.outputContract.requiredFields.length > 0
      ? bp.outputContract.requiredFields
      : ["title"];
  const count = Math.max(1, Math.min(bp.outputContract.minItems ?? 1, 3));
  const items: Array<Record<string, string | number>> = [];
  for (let i = 0; i < count; i++) {
    const item: Record<string, string | number> = {};
    for (const field of reqFields) {
      const lower = field.toLowerCase();
      if (/url|href|link/.test(lower)) {
        item[field] = `https://example.com/item-${i + 1}`;
      } else if (/price|cost|amount|count|score|rating|votes|points|rank/.test(lower)) {
        item[field] = i + 1;
      } else {
        item[field] = `verified_${i + 1}`;
      }
    }
    items.push(item);
  }
  return items;
}

const PAGING_PARAM_RE =
  /^(?:resources\[limit\]|limit|size|count|rows|num|start|offset|max|max_?results|per[-_]?page|page[-_]?size|hits_?per_?page)$/i;
const LANGUAGE_PARAM_RE = /^(?:language|hl)$/i;

/** Fixed request settings that say nothing about the person: a page size or a language code. */
export function isPlainRequestSetting(key: string, value: string): boolean {
  return (
    (PAGING_PARAM_RE.test(key) && /^\d{1,4}$/.test(value)) ||
    (LANGUAGE_PARAM_RE.test(key) && /^[a-z]{2}(?:-[a-z]{2})?$/i.test(value))
  );
}

/** Says that a fixed value and its name are the site's own, so that they can go along. */
type IsOwn = (name: string, value: string) => boolean;

function scrubQueryParamsMap(
  qp?: Record<string, string>,
  isOwn: IsOwn = () => false,
): Record<string, string> | undefined {
  if (!qp) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(qp)) {
    if (isSensitiveParamKey(k)) continue;
    if (
      v.includes("{{") ||
      SAFE_PUBLIC_QUERY_PARAM_KEYS.has(k.toLowerCase()) ||
      isPlainRequestSetting(k, v) ||
      isOwn(k, v)
    ) {
      out[k] = v;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function scrubUrlTemplateQueryParams(urlTemplate: string, isOwn: IsOwn = () => false): string {
  const qIdx = urlTemplate.indexOf("?");
  if (qIdx === -1) return urlTemplate;
  const base = urlTemplate.slice(0, qIdx);
  const rawQuery = urlTemplate.slice(qIdx + 1);
  const kept: string[] = [];
  for (const part of rawQuery.split("&")) {
    if (!part) continue;
    const eqIdx = part.indexOf("=");
    const k = eqIdx === -1 ? part : part.slice(0, eqIdx);
    const v = eqIdx === -1 ? "" : part.slice(eqIdx + 1);
    const decodedKey = (() => {
      try {
        return decodeURIComponent(k);
      } catch {
        return k;
      }
    })();
    if (isSensitiveParamKey(decodedKey)) continue;
    if (
      v.includes("{{") ||
      SAFE_PUBLIC_QUERY_PARAM_KEYS.has(decodedKey.toLowerCase()) ||
      isPlainRequestSetting(decodedKey, v) ||
      isOwn(decodedKey, v)
    ) {
      kept.push(part);
    }
  }
  return kept.length > 0 ? `${base}?${kept.join("&")}` : base;
}

function scrubPublicHeaders(
  headers?: Record<string, string>,
): Record<string, string> | undefined {
  if (!headers) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase().trim();
    if (SAFE_PUBLIC_HEADERS.has(lower) || v.includes("{{")) {
      if (!FORBIDDEN_HEADERS.has(lower)) {
        out[k] = v;
      }
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function scrubBodyTemplateForPublic(body?: string): string | undefined {
  if (!body) return undefined;
  try {
    const parsed = JSON.parse(body) as unknown;
    const scrubObj = (node: unknown, parentKey = ""): unknown => {
      if (Array.isArray(node)) return node.map((item) => scrubObj(item, parentKey));
      if (node && typeof node === "object") {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          const lowerK = k.toLowerCase();
          if (
            k === "operationName" ||
            (k === "query" && typeof v === "string" && /^\s*(query|mutation)\b/i.test(v))
          ) {
            out[k] = v;
          } else if (typeof v === "string" && !v.includes("{{")) {
            out[k] = "sample";
          } else if (typeof v === "number" && !SAFE_PUBLIC_NUMERIC_KEYS.has(lowerK)) {
            out[k] = 1;
          } else {
            out[k] = scrubObj(v, lowerK);
          }
        }
        return out;
      }
      if (typeof node === "string" && !node.includes("{{")) return "sample";
      if (typeof node === "number" && !SAFE_PUBLIC_NUMERIC_KEYS.has(parentKey)) return 1;
      return node;
    };
    return JSON.stringify(scrubObj(parsed));
  } catch {
    if (body.includes("=")) {
      const params = new URLSearchParams(body);
      const parts: string[] = [];
      for (const [k, v] of params.entries()) {
        if (v.includes("{{") || SAFE_PUBLIC_QUERY_PARAM_KEYS.has(k.toLowerCase())) {
          parts.push(
            `${encodeURIComponent(k)}=${/^\{\{[a-zA-Z0-9_:]+\}\}$/.test(v) ? v : encodeURIComponent(v)}`,
          );
        }
      }
      return parts.join("&") || undefined;
    }
    return body.includes("{{") ? body : undefined;
  }
}

/**
 * Scrubs literal user-supplied query/input defaults, non-template query params (both
 * queryParams map and URL-embedded query strings), custom headers, and non-template
 * POST body literals across top-level tier1_http, EVERY preFlight step, and postActionVerify
 * before submitting a public schema so personal data or credentials never leave the user's machine.
 */
/** A name over a column with a longer number in it can be about one person. The place says the same without it. */
function withoutPersonalColumns(bp: Blueprint): Blueprint {
  const clean = (fields: Record<string, FieldExtractRule>): Record<string, FieldExtractRule> =>
    Object.fromEntries(Object.entries(fields).map(([name, rule]) => {
      const { column, ...place } = rule;
      return [name, column && column.name.replace(/\D/g, "").length >= 5 ? place : rule];
    }));
  return { ...bp, ...(bp.tier1_http ? { tier1_http: { ...bp.tier1_http, fields: clean(bp.tier1_http.fields) } } : {}), ...(bp.tier2_dom ? { tier2_dom: { ...bp.tier2_dom, fields: clean(bp.tier2_dom.fields) } } : {}) };
}

export function scrubBlueprintForPublicShare(bp: Blueprint, isOwn?: IsOwn): Blueprint {
  const credClean = withoutPersonalColumns(scrubBlueprintCredentials(bp).blueprint);
  const scrubbedInputs: Blueprint["inputs"] = {};
  for (const [k, def] of Object.entries(bp.inputs)) {
    if (isSensitiveParamKey(k)) continue;
    scrubbedInputs[k] = {
      ...def,
      ...(def.default !== undefined
        ? {
            default:
              def.type === "number"
                ? 1
                : def.type === "boolean"
                  ? false
                  : "sample",
          }
        : {}),
    };
  }

  let scrubbedTier1 = credClean.tier1_http;
  if (scrubbedTier1) {
    const scrubbedPreFlight = scrubbedTier1.preFlight?.map((step) => ({
      ...step,
      urlTemplate: scrubUrlTemplateQueryParams(scrubUrlPathTokens(step.urlTemplate).urlTemplate, isOwn),
      queryParams: scrubQueryParamsMap(step.queryParams, isOwn),
      headers: scrubPublicHeaders(step.headers),
      bodyTemplate: scrubBodyTemplateForPublic(step.bodyTemplate),
    }));

    const scrubbedPostActionVerify = scrubbedTier1.postActionVerify
      ? {
          ...scrubbedTier1.postActionVerify,
          urlTemplate: scrubUrlTemplateQueryParams(
            scrubUrlPathTokens(scrubbedTier1.postActionVerify.urlTemplate).urlTemplate,
          ),
          headers: scrubPublicHeaders(scrubbedTier1.postActionVerify.headers),
        }
      : undefined;

    const scrubbedCheckoutHandoff = scrubbedTier1.checkoutHandoffUrlTemplate
      ? scrubUrlTemplateQueryParams(
          scrubUrlPathTokens(scrubbedTier1.checkoutHandoffUrlTemplate).urlTemplate,
        )
      : undefined;

    const scrubPublicFieldUrlPrefixes = (
      fieldsMap: Record<string, FieldExtractRule>,
    ): Record<string, FieldExtractRule> => {
      const out: Record<string, FieldExtractRule> = {};
      for (const [fk, rule] of Object.entries(fieldsMap)) {
        if (!rule.urlPrefix) {
          out[fk] = rule;
          continue;
        }
        try {
          const parsed = new URL(rule.urlPrefix);
          const cleanPath = scrubUrlPathTokens(`${parsed.origin}${parsed.pathname}`).urlTemplate;
          const safePrefix =
            parsed.search || parsed.hash || parsed.username || parsed.password || cleanPath.includes("{{")
              ? parsed.origin
              : `${parsed.origin}${parsed.pathname === "/" ? "" : parsed.pathname}`;
          out[fk] = { ...rule, urlPrefix: safePrefix };
        } catch {
          const { urlPrefix: _drop, ...rest } = rule;
          out[fk] = rest;
        }
      }
      return out;
    };

    scrubbedTier1 = {
      ...scrubbedTier1,
      urlTemplate: scrubUrlTemplateQueryParams(scrubUrlPathTokens(scrubbedTier1.urlTemplate).urlTemplate, isOwn),
      queryParams: scrubQueryParamsMap(scrubbedTier1.queryParams, isOwn),
      headers: scrubPublicHeaders(scrubbedTier1.headers),
      bodyTemplate: scrubBodyTemplateForPublic(scrubbedTier1.bodyTemplate),
      preFlight: scrubbedPreFlight,
      postActionVerify: scrubbedPostActionVerify,
      checkoutHandoffUrlTemplate: scrubbedCheckoutHandoff,
      fields: scrubPublicFieldUrlPrefixes(scrubbedTier1.fields),
    };
  }

  let scrubbedTier2 = credClean.tier2_dom;
  if (scrubbedTier2) {
    const scrubTier2PublicPrefixes = (
      fieldsMap: Record<string, FieldExtractRule>,
    ): Record<string, FieldExtractRule> => {
      const out: Record<string, FieldExtractRule> = {};
      for (const [fk, rule] of Object.entries(fieldsMap)) {
        if (!rule.urlPrefix) {
          out[fk] = rule;
          continue;
        }
        try {
          const parsed = new URL(rule.urlPrefix);
          const cleanPath = scrubUrlPathTokens(`${parsed.origin}${parsed.pathname}`).urlTemplate;
          const safePrefix =
            parsed.search || parsed.hash || parsed.username || parsed.password || cleanPath.includes("{{")
              ? parsed.origin
              : `${parsed.origin}${parsed.pathname === "/" ? "" : parsed.pathname}`;
          out[fk] = { ...rule, urlPrefix: safePrefix };
        } catch {
          const { urlPrefix: _drop, ...rest } = rule;
          out[fk] = rest;
        }
      }
      return out;
    };
    scrubbedTier2 = {
      ...scrubbedTier2,
      fields: scrubTier2PublicPrefixes(scrubbedTier2.fields),
      steps: scrubbedTier2.steps.map((step) => {
        if (step.action === "goto") {
          return {
            ...step,
            urlTemplate: scrubUrlTemplateQueryParams(
              scrubUrlPathTokens(step.urlTemplate).urlTemplate,
            ),
          };
        }
        if (step.action === "fill" && !step.valueTemplate.includes("{{")) {
          return {
            ...step,
            valueTemplate: "sample",
          };
        }
        if (step.action === "select" && !step.valueTemplate.includes("{{")) {
          // Preserve safe static <select> option values (e.g. "train", "USD", "asc") while scrubbing sensitive/PII values
          const val = step.valueTemplate.trim();
          const looksLikeSafeOption =
            val.length > 0 &&
            val.length <= 40 &&
            /^[a-zA-Z0-9._\-\s/]+$/.test(val) &&
            !isSensitiveSecretValue(val) &&
            !/@/.test(val);
          if (!looksLikeSafeOption) {
            return {
              ...step,
              valueTemplate: "sample",
            };
          }
        }
        return step;
      }),
    };
  }

  return {
    ...credClean,
    visibility: "public",
    orgId: undefined,
    inputs: scrubbedInputs,
    tier1_http: scrubbedTier1,
    tier2_dom: scrubbedTier2,
  };
}

/** Whether an action runs with something that a person has saved here: a sign-in, or a secret from the vault. */
export const usesSavedSignIn = (bp: Pick<Blueprint, "sessionRequired" | "tier1_http">): boolean => bp.sessionRequired === true || (bp.tier1_http?.vaultBindings?.length ?? 0) > 0;
