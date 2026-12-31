import { normalizeDomain } from "../registry/store.js";
import { sanitizeBlueprint, type Blueprint, type FieldExtractRule } from "../schema/blueprint.js";

/**
 * Most companies keep their open positions at one of a few services, whatever their own careers page looks like.
 * Those services give the whole list to everybody at a public address. Which one it is, and under which name, stands
 * in the page.
 */

interface Service {
  name: string;
  /** Where the name of the company stands in an address of the service. */
  seen: RegExp[];
  /** Says only that the service is used, not under which name. */
  hint: RegExp;
  request: (board: string) => { url: string; query?: Record<string, string>; path: string; fields: Record<string, string> };
}

const NAME = "([A-Za-z0-9][A-Za-z0-9._-]{1,79})";
const at = (address: string) => new RegExp(address.replace("NAME", NAME), "gi");

const SERVICES: Service[] = [
  {
    name: "Greenhouse",
    seen: [at(String.raw`greenhouse\.io\/embed\/job_(?:board|app)(?:\/js)?\?(?:[^"'\s<>?]{0,300}?&(?:amp;)?)?for=NAME`), at(String.raw`(?:job-)?boards(?:-api)?(?:\.eu)?\.greenhouse\.io\/(?:v1\/boards\/)?(?!embed\b|v1\b)NAME`)],
    hint: /gh_jid=|greenhouse\.io/i,
    request: (b) => ({ url: `https://boards-api.greenhouse.io/v1/boards/${b}/jobs`, path: "jobs", fields: { title: "title", location: "location.name", updatedAt: "updated_at", url: "absolute_url" } }),
  },
  {
    name: "Ashby",
    seen: [at(String.raw`jobs\.ashbyhq\.com\/NAME`), at(String.raw`api\.ashbyhq\.com\/posting-api\/job-board\/NAME`)],
    hint: /ashby_jid=|ashbyhq\.com|ashby_embed/i,
    request: (b) => ({ url: `https://api.ashbyhq.com/posting-api/job-board/${b}`, path: "jobs", fields: { title: "title", department: "department", location: "location", employmentType: "employmentType", url: "jobUrl" } }),
  },
  {
    name: "Lever",
    seen: [at(String.raw`(?:jobs|api)(?:\.eu)?\.lever\.co\/(?:v0\/postings\/)?(?!v0\b)NAME`)],
    hint: /lever\.co|lever-source/i,
    request: (b) => ({ url: `https://api.lever.co/v0/postings/${b}`, query: { mode: "json" }, path: "$", fields: { title: "text", team: "categories.team", location: "categories.location", url: "hostedUrl" } }),
  },
  {
    name: "Workable",
    seen: [at(String.raw`apply\.workable\.com\/(?:api\/v\d\/(?:widget\/)?accounts\/)?(?!api\b|j\b)NAME`)],
    hint: /workable\.com/i,
    request: (b) => ({ url: `https://apply.workable.com/api/v1/widget/accounts/${b}`, path: "jobs", fields: { title: "title", department: "department", location: "country", employmentType: "employment_type", url: "url" } }),
  },
  {
    name: "SmartRecruiters",
    seen: [at(String.raw`(?:careers|jobs|api)\.smartrecruiters\.com\/(?:v1\/companies\/)?(?!v1\b|my-applications\b)NAME`)],
    hint: /smartrecruiters\.com/i,
    request: (b) => ({ url: `https://api.smartrecruiters.com/v1/companies/${b}/postings`, query: { limit: "100" }, path: "content", fields: { title: "name", department: "department.label", location: "location.city", updatedAt: "releasedDate", url: "ref" } }),
  },
  {
    name: "Recruitee",
    seen: [at(String.raw`\/\/NAME\.recruitee\.com`)],
    hint: /recruitee\.com/i,
    request: (b) => ({ url: `https://${b}.recruitee.com/api/offers/`, path: "offers", fields: { title: "title", department: "department", location: "location", employmentType: "employment_type_code", url: "careers_url" } }),
  },
];

export interface JobBoard {
  service: string;
  board: string;
  blueprint: Blueprint;
  /** The page did not say the name, so the answer has to show that it is this company. */
  isGuess: boolean;
}

const isName = (board: string) => !/^(?:www|api|jobs?|careers?|embed|assets|static|cdn|js|css|img|images|widget|search|company|about|legal|privacy|help|support|login|v\d)$/i.test(board);

/** The boards that a careers page points to, the one that is named most often first. */
export function findJobBoards(html: string, pageUrl: string, domain: string, intent: string): JobBoard[] {
  // Addresses inside data are written with "\/" or "\u002F".
  const text = html.slice(0, 4_000_000).replace(/\\u002[fF]/g, "/").replace(/\\\//g, "/").replace(/%2F/gi, "/");
  const found: Array<{ service: Service; board: string; count: number }> = [];
  for (const service of SERVICES) {
    const counts = new Map<string, number>();
    for (const pattern of service.seen) for (const m of text.matchAll(pattern)) if (isName(m[1]!)) counts.set(m[1]!, (counts.get(m[1]!) ?? 0) + 1);
    for (const [board, count] of [...counts].sort((a, b) => b[1] - a[1]).slice(0, 2)) found.push({ service, board, count });
  }
  const boards: JobBoard[] = found.sort((a, b) => b.count - a.count).map(({ service, board }) => ({ service: service.name, board, blueprint: actionFor(service, board, domain, intent), isGuess: false }));
  const own = normalizeDomain(domain).replace(/^www\./, "").split(".").slice(-2)[0]!.toLowerCase();
  // A company with several boards at one service ("acme-later") keeps the main one under its own name.
  for (const { service, board } of found) {
    if (own.length >= 3 && board.toLowerCase() !== own && board.toLowerCase().startsWith(own) && !boards.some((b) => b.service === service.name && b.board.toLowerCase() === own)) {
      boards.push({ service: service.name, board: own, blueprint: actionFor(service, own, domain, intent), isGuess: false });
    }
  }
  if (boards.length === 0) {
    for (const service of SERVICES) if (service.hint.test(text)) boards.push({ service: service.name, board: own, blueprint: actionFor(service, own, domain, intent), isGuess: true });
  }
  return boards.slice(0, 4);
}

function actionFor(service: Service, board: string, domain: string, intent: string): Blueprint {
  const { url, query, path, fields } = service.request(encodeURIComponent(board));
  const site = normalizeDomain(domain);
  return sanitizeBlueprint({
    id: `${site}/${intent}`,
    domain: site,
    intent,
    actionKind: "read",
    description: `Open positions at ${site}, from its public ${service.name} job board.`,
    version: 1,
    updatedAt: new Date().toISOString(),
    source: "learned",
    inputs: {},
    tier1_http: {
      method: "GET",
      urlTemplate: url,
      ...(query ? { queryParams: query } : {}),
      headers: { accept: "application/json" },
      impersonate: "chrome",
      responseType: "json",
      itemsPath: path,
      dedupeBy: "url",
      fields: Object.fromEntries(Object.entries(fields).map(([name, at]): [string, FieldExtractRule] => [name, { path: at, transform: name === "url" ? "url" : "trim", regexGroup: 1 }])),
    },
    outputContract: { minItems: 1, requiredFields: ["title", "url"], minFieldCoverage: 0.9 },
  });
}

/** Links of a careers page that lead to the list itself. */
export function linksToOpenPositions(links: Array<{ text: string; url: string }>, pageUrl: string): string[] {
  const here = new URL(pageUrl);
  const good = links.filter(({ text, url }) => {
    if (!URL.canParse(url)) return false;
    const to = new URL(url);
    if (!/^https?:$/.test(to.protocol) || to.href.replace(/#.*$/, "") === here.href.replace(/#.*$/, "")) return false;
    const words = text.replace(/\s+/g, " ").trim();
    return words.length <= 60 && /\b(?:open|current|all|view|see|browse|explore|find|search)\b.{0,20}\b(?:roles?|positions?|jobs?|openings?|vacancies|opportunities)\b|^(?:open roles|job openings|openings|jobs|join us|join the team)$|\uCC44\uC6A9\s*(?:\uACF5\uACE0|\uC911)|\uACF5\uACE0\s*\uBCF4\uAE30/i.test(words);
  });
  return [...new Set(good.map(({ url }) => url.replace(/#.*$/, "")))].slice(0, 2);
}

const JOB_WORDS =
  /\b(?:engineer(?:ing)?|developer|designer|manager|director|head|lead|principal|staff|senior|junior|analyst|scientist|researcher|specialist|associate|assistant|coordinator|executive|representative|recruiter|counsel|attorney|accountant|architect|administrator|consultant|intern(?:ship)?|technician|nurse|teacher|operator|officer|partner|strategist|marketer|writer|editor|producer|supervisor|buyer|planner|sales|support|success|operations|finance|product|marketing|vp|president|chef|driver|cashier|barista|warehouse)\b|\uC5D4\uC9C0\uB2C8\uC5B4|\uAC1C\uBC1C\uC790|\uB514\uC790\uC774\uB108|\uB9E4\uB2C8\uC800|\uB2F4\uB2F9\uC790?|\uCC44\uC6A9|\uC778\uD134|\uC5F0\uAD6C\uC6D0/i;

/** Names of people, countries or products under "careers" are no positions. */
export function looksLikeJobs(items: Array<Record<string, unknown>>): boolean {
  const rows = items.slice(0, 12);
  if (rows.length === 0) return false;
  const named = rows.filter((row) => JOB_WORDS.test(String(row.title ?? "")) && !/\b\d+\s+open\b/i.test(String(row.title ?? ""))).length;
  return named >= rows.length * 0.4;
}

/** "list_jobs", "open_roles" and the like, but not the details of one position. */
export const isListOfJobs = (intent: string): boolean => /(?:^|_)(?:jobs|careers|openings|vacancies|open_(?:roles|positions))(?:_|$)/i.test(intent) && !/detail/i.test(intent);
