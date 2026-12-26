/**
 * Compact public-suffix rules shared by every cookie parser and same-site check.
 *
 * This is a curated subset of the Public Suffix List: ccTLD registry suffixes (`co.uk`, `com.br`)
 * plus shared hosting roots where each subdomain belongs to a different customer (`web.app`,
 * `myshopify.com`). A cookie scoped to one of these names would reach unrelated tenants.
 */

/** Second-level labels that act as registry suffixes under (almost) every two-letter TLD. */
const GENERIC_CC_SECOND_LEVEL = new Set([
  "ac", "co", "com", "edu", "gob", "gouv", "gov", "mil", "net", "org",
]);

/** Additional registry labels that are only suffixes under specific ccTLDs. */
const CC_SECOND_LEVEL: Record<string, readonly string[]> = {
  ar: ["int", "mutual", "tur"],
  at: ["gv", "or"],
  au: ["asn", "id"],
  br: ["adv", "app", "art", "blog", "eco", "eng", "esp", "ind", "inf", "jus", "leg", "med", "mp", "tur", "tv"],
  cn: ["ah", "bj", "cq", "fj", "gd", "gs", "gx", "gz", "ha", "hb", "he", "hi", "hl", "hn", "jl", "js", "jx", "ln", "nm", "nx", "qh", "sc", "sd", "sh", "sn", "sx", "tj", "xj", "xz", "yn", "zj"],
  eg: ["eun", "name", "sci"],
  es: ["nom"],
  fr: ["asso", "nom", "prd", "presse", "tm"],
  hk: ["idv"],
  id: ["biz", "desa", "go", "my", "or", "ponpes", "sch", "web"],
  il: ["idf", "k12", "muni"],
  in: ["firm", "gen", "ind", "nic", "res"],
  jp: ["ad", "ed", "go", "gr", "lg", "ne", "or"],
  ke: ["go", "info", "me", "mobi", "ne", "or", "sc"],
  kr: ["busan", "es", "go", "hs", "jeju", "kg", "ms", "ne", "or", "pe", "re", "sc", "seoul"],
  my: ["name"],
  nz: ["cri", "geek", "gen", "govt", "health", "iwi", "kiwi", "maori", "parliament", "school"],
  ph: ["i", "ngo"],
  pl: ["biz", "info", "nom", "shop", "sklep", "waw"],
  sg: ["per"],
  th: ["go", "in", "mi", "or"],
  tr: ["av", "bbs", "bel", "biz", "dr", "gen", "info", "k12", "name", "pol", "tel", "tv", "web"],
  tw: ["club", "ebiz", "game", "idv"],
  ua: ["in", "kiev", "kyiv", "lviv", "od"],
  uk: ["ltd", "me", "nhs", "plc", "police", "sch"],
  vn: ["biz", "health", "info", "int", "name", "pro"],
  za: ["law", "nom", "web"],
};

/** Shared hosting / PaaS roots: every direct subdomain is a different tenant. */
const SHARED_HOSTING_SUFFIXES = new Set([
  "amplifyapp.com", "app.github.dev", "appspot.com", "azurewebsites.net", "blob.core.windows.net",
  "bubbleapps.io", "cloudapp.net", "cloudfront.net", "cloudfunctions.net", "csb.app", "deno.dev",
  "duckdns.org", "edgecompute.app", "elasticbeanstalk.com", "firebaseapp.com", "fly.dev",
  "framer.app", "framer.website", "gitbook.io", "github.io", "gitlab.io", "glitch.me",
  "herokuapp.com", "hf.space", "loca.lt", "myshopify.com", "netlify.app", "ngrok-free.app",
  "ngrok.app", "ngrok.dev", "ngrok.io", "notion.site", "now.sh", "onrender.com", "pages.dev",
  "r.appspot.com", "railway.app", "readthedocs.io", "repl.co", "replit.app", "replit.dev",
  "run.app", "a.run.app", "s3.amazonaws.com", "streamlit.app", "supabase.co", "supabase.in",
  "supabase.net", "surge.sh", "trafficmanager.net", "translate.goog", "trycloudflare.com",
  "up.railway.app", "vercel.app", "web.app", "webcontainer.io", "webflow.io", "wixsite.com",
  "workers.dev", "azurecontainerapps.io",
]);

/** Regional or numbered variants of shared hosting roots. */
const SHARED_HOSTING_PATTERNS: readonly RegExp[] = [
  /^blogspot\.[a-z]{2,3}(?:\.[a-z]{2})?$/,
  /^s3[.-](?:website[.-]|dualstack\.)?[a-z]{2}(?:-[a-z]+)+-\d\.amazonaws\.com$/,
  /^(?:execute-api|elb)\.[a-z]{2}(?:-[a-z]+)+-\d\.amazonaws\.com$/,
  /^[a-z]{2}(?:-[a-z]+)+-\d\.elb\.amazonaws\.com$/,
  /^[a-z]{2}(?:-[a-z]+)+-\d\.(?:elasticbeanstalk\.com|awsapprunner\.com)$/,
  /^lambda-url\.[a-z]{2}(?:-[a-z]+)+-\d\.on\.aws$/,
  /^(?:[a-z0-9]+\.)?\d\.azurestaticapps\.net$|^azurestaticapps\.net$/,
  /^[a-z0-9]+\.cloudapp\.azure\.com$/,
];

function cleanHostname(raw: string): string {
  return raw.trim().toLowerCase().replace(/^\.+/, "").replace(/\.$/, "");
}

export function isIpOrLocalHostname(host: string): boolean {
  const h = cleanHostname(host).replace(/^\[|\]$/g, "");
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) ||
    h.includes(":")
  );
}

/** True when `domain` is a hosting platform whose subdomains each belong to a different customer. */
export function isSharedHostingSuffix(domain: string): boolean {
  const clean = cleanHostname(domain);
  return SHARED_HOSTING_SUFFIXES.has(clean) || SHARED_HOSTING_PATTERNS.some((re) => re.test(clean));
}

/** True when `domain` is a name under which unrelated parties register their own subdomains. */
export function isPublicSuffix(domain: string): boolean {
  const clean = cleanHostname(domain);
  if (!clean) return true;
  if (isIpOrLocalHostname(clean)) return false;
  const labels = clean.split(".").filter(Boolean);
  if (labels.length < 2) return true;
  if (SHARED_HOSTING_SUFFIXES.has(clean)) return true;
  if (SHARED_HOSTING_PATTERNS.some((re) => re.test(clean))) return true;
  if (labels.length === 2) {
    const [second, tld] = labels as [string, string];
    if (tld.length === 2) {
      if (GENERIC_CC_SECOND_LEVEL.has(second)) return true;
      if (Object.hasOwn(CC_SECOND_LEVEL, tld) && CC_SECOND_LEVEL[tld]!.includes(second)) return true;
    }
  }
  return false;
}

/**
 * Registrable domain (eTLD+1) for `host`, or `null` when the host is itself a public suffix.
 * IP literals and localhost are returned unchanged.
 */
export function getRegistrableDomain(host: string): string | null {
  const clean = cleanHostname(host);
  if (!clean) return null;
  if (isIpOrLocalHostname(clean)) return clean;
  const labels = clean.split(".").filter(Boolean);
  // Longest matching suffix wins, so walk from the full name towards the TLD.
  for (let i = 0; i < labels.length; i++) {
    if (isPublicSuffix(labels.slice(i).join("."))) {
      return i === 0 ? null : labels.slice(i - 1).join(".");
    }
  }
  return clean;
}

/**
 * True for one name with two endings, such as notion.so and notion.com. On shared hosting anybody can take a name, so
 * there it says nothing.
 */
export function isSameNameElsewhere(a: string, b: string): boolean {
  const [left, right] = [a, b].map((host) => (isIpOrLocalHostname(cleanHostname(host)) ? null : getRegistrableDomain(host)));
  if (!left || !right || left === right) return false;
  const [nameA, ...endingA] = left.split(".");
  const [nameB, ...endingB] = right.split(".");
  return nameA === nameB && nameA!.length > 1 && ![endingA, endingB].some((ending) => isSharedHostingSuffix(ending.join(".")));
}

/** True when both hosts belong to the same registrable domain (never true across shared hosting). */
export function isSameSiteHost(a: string, b: string): boolean {
  const left = cleanHostname(a);
  const right = cleanHostname(b);
  if (!left || !right) return false;
  if (left === right) return true;
  if (isIpOrLocalHostname(left) || isIpOrLocalHostname(right)) return false;
  const siteA = getRegistrableDomain(left);
  return siteA !== null && siteA === getRegistrableDomain(right);
}
