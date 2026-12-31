import type * as cheerio from "cheerio";

/**
 * Server HTML can look complete while the values that matter are still `--` or "Loading", because a
 * script fills them in later. This finds those spots so a direct-HTTP read never passes a
 * placeholder off as data.
 */
export interface DynamicContent {
  /** True when a direct read misses what the page is mainly there to show. */
  primary: boolean;
  /** Elements still waiting for a script, such as `#price "--"`. */
  placeholders: string[];
  /** Content documents embedded as iframes, which are not part of this HTML. */
  frames: string[];
  hint: string;
}

type Node = ReturnType<cheerio.CheerioAPI>[number];
type Element = Extract<Node, { tagName: string }>;

const VALUE_PLACEHOLDER_RE = /^(?:[$€£¥₩]\s*)?(?:-{2,}(?:[.:,]-+)*|\.{3}|…)(?:\s*[%°a-z]{1,4})?$/i;
const DASH_PLACEHOLDER_RE = /^[-\u2013\u2014]$/;
const LOADING_TEXT_RE =
  /^(?:(?:loading|fetching|please wait|chargement|cargando|carregando|wird geladen)(?![a-z]).{0,60}|(?:\uBD88\uB7EC\uC624\uB294 \uC911|\uB85C\uB529|\uB85C\uB4DC \uC911|\uC7A0\uC2DC\uB9CC|\u8AAD\u307F\u8FBC\u307F\u4E2D|\u52A0\u8F7D\u4E2D|\u6B63\u5728\u52A0\u8F7D).{0,30})$/i;
const LOADER_CLASS_RE = /(?:^|[\s_-])(?:skeleton|shimmer|spinner|loader|placeholder-glow)(?:$|[\s_-])/i;
const HIDDEN_CLASS_RE = /(?:^|\s)(?:sr-only|visually-hidden|d-none|hidden|screen-reader-text)(?:$|\s)/i;
const SKIPPED_TAGS = new Set(["script", "style", "noscript", "template", "svg", "head", "button", "select", "option"]);
const LIST_TAGS = new Set(["tbody", "table", "ul", "ol", "dl"]);
const NON_CONTENT_FRAME_RE =
  /(?:googletagmanager|doubleclick|googlesyndication|google-analytics|recaptcha|hcaptcha|challenges\.cloudflare|facebook|twitter|platform\.x|youtube|youtu\.be|vimeo|hotjar|intercom|stripe|paypal|braintree|adyen|consent|onetrust|cookiebot|disqus)/i;
const DOM_WRITE_RE =
  /\.(?:textContent|innerText|innerHTML|value)\s*=(?!=)|insertAdjacentHTML|appendChild|replaceChildren|\.append\(|\.html\(|\.text\(/;
const MAX_INLINE_JS = 300_000;
const MAX_NODES = 40_000;
/** Below this much text a page has little to offer besides what its scripts load. */
const SPARSE_TEXT_CHARS = 1_200;

function isExecutableScript(el: Element): boolean {
  const type = (el.attribs.type ?? "").trim().toLowerCase();
  return type === "" || type === "module" || /(?:java|ecma)script$/.test(type);
}

/** Ids and classes that inline scripts look up, when those scripts also write to the DOM. */
function scriptTargets(js: string): Set<string> {
  const targets = new Set<string>();
  if (!DOM_WRITE_RE.test(js)) return targets;
  for (const m of js.matchAll(/getElementById\(\s*['"`]([\w:.-]{1,80})/g)) targets.add(`#${m[1]}`);
  for (const m of js.matchAll(/(?:querySelector(?:All)?|\$|jQuery)\(\s*['"`]([^'"`]{1,120})/g)) {
    for (const token of m[1]!.match(/[#.][\w-]+|\[data-[\w-]+/g) ?? []) targets.add(token);
    if (/^[a-z][a-z0-9]*$/i.test(m[1]!)) targets.add(m[1]!.toLowerCase());
  }
  return targets;
}

function isHidden(el: Element): boolean {
  const a = el.attribs;
  return (
    a.hidden !== undefined ||
    a["aria-hidden"] === "true" ||
    /display\s*:\s*none|visibility\s*:\s*hidden/i.test(a.style ?? "") ||
    HIDDEN_CLASS_RE.test(a.class ?? "")
  );
}

function describe(el: Element, text: string): string {
  const dataAttr = Object.keys(el.attribs).find((k) => k.startsWith("data-"));
  const cls = (el.attribs.class ?? "").split(/\s+/).find(Boolean);
  const name = el.attribs.id
    ? `#${el.attribs.id}`
    : dataAttr
      ? `${el.tagName}[${dataAttr}]`
      : `${el.tagName}${cls ? `.${cls}` : ""}`;
  return `${name.slice(0, 60)} ${text ? JSON.stringify(text.slice(0, 40)) : "(empty)"}`;
}

export function detectDynamicContent(
  $: cheerio.CheerioAPI,
  resolveFrameUrl: (src: string) => string,
): DynamicContent | undefined {
  const body = $("body")[0] as Element | undefined;
  if (!body) return undefined;

  let hasScript = false;
  let js = "";
  $("script").each((_, node) => {
    const el = node as Element;
    if (!isExecutableScript(el)) return;
    hasScript = true;
    if (!el.attribs.src && js.length < MAX_INLINE_JS) js += `${$(el).text()}\n`;
  });
  const targets = scriptTargets(js.slice(0, MAX_INLINE_JS));
  const isTarget = (el: Element) =>
    targets.has(`#${el.attribs.id ?? ""}`) ||
    targets.has(el.tagName) ||
    (el.attribs.class ?? "").split(/\s+/).some((c) => c && targets.has(`.${c}`)) ||
    Object.keys(el.attribs).some((k) => targets.has(`[${k}`));

  // A value or a data table waiting for a script matters on any page. A loading message in a long
  // article is usually a side panel, so it only counts as primary when there is little else.
  // An empty list or skeleton proves nothing on a page that otherwise reads fine.
  const certain: string[] = [];
  const likely: string[] = [];
  const weak: string[] = [];
  const frames: string[] = [];
  let textChars = 0;
  let visited = 0;
  const stack: Node[] = [body as unknown as Node];
  while (stack.length > 0 && visited++ < MAX_NODES) {
    const node = stack.pop()!;
    if (node.type === "text") {
      textChars += ((node as unknown as { data?: string }).data ?? "").replace(/\s+/g, " ").trim().length;
      continue;
    }
    if (!("tagName" in node)) continue;
    const el = node as Element;
    if (SKIPPED_TAGS.has(el.tagName) || isHidden(el)) continue;
    if (el.tagName === "iframe") {
      const src = (el.attribs.src ?? "").trim();
      const tiny = [el.attribs.width, el.attribs.height].some((v) => v !== undefined && Number.parseInt(v, 10) <= 2);
      if (src && !tiny && !/^(?:about|javascript|data|blob):/i.test(src) && !NON_CONTENT_FRAME_RE.test(src)) {
        const url = resolveFrameUrl(src);
        if (url) frames.push(url);
      }
      continue;
    }
    const childElements = el.children.filter((c) => "tagName" in c);
    if (hasScript && el !== body) {
      const text = childElements.length === 0 ? $(el).text().replace(/\s+/g, " ").trim() : "";
      const identified = Boolean(el.attribs.id) || Object.keys(el.attribs).some((k) => k.startsWith("data-"));
      if (childElements.length === 0) {
        if (VALUE_PLACEHOLDER_RE.test(text) && (identified || isTarget(el))) certain.push(describe(el, text));
        else if (DASH_PLACEHOLDER_RE.test(text) && isTarget(el)) certain.push(describe(el, text));
        else if (LOADING_TEXT_RE.test(text)) likely.push(describe(el, text));
        else if (!text && LIST_TAGS.has(el.tagName)) {
          if (isTarget(el) && el.tagName.startsWith("t")) certain.push(describe(el, ""));
          else if (isTarget(el)) likely.push(describe(el, ""));
          else if (identified) weak.push(describe(el, ""));
        } else if (!text && (el.attribs["aria-busy"] === "true" || LOADER_CLASS_RE.test(el.attribs.class ?? ""))) {
          weak.push(describe(el, ""));
        }
      }
    }
    for (let i = el.children.length - 1; i >= 0; i--) stack.push(el.children[i]! as Node);
  }

  const sparse = textChars < SPARSE_TEXT_CHARS;
  if (sparse) likely.push(...weak);
  if (certain.length + likely.length + frames.length === 0) return undefined;
  const placeholders = Array.from(new Set([...certain, ...likely])).slice(0, 8);
  return {
    primary: certain.length > 0 || (sparse && likely.length + frames.length > 0),
    placeholders,
    frames: Array.from(new Set(frames)).slice(0, 5),
    hint:
      placeholders.length > 0
        ? "JavaScript fills in these values after the page loads. Open the page in a browser to read them."
        : "Part of this page is in an iframe. Open the page in a browser to read it.",
  };
}
