import * as cheerio from "cheerio";

const MAX_SAFE_DOM_DEPTH = 256;
/** Cheerio's `.find()` compares all children of its starting point with each other: 20,000 of them take a minute. */
const MAX_SAFE_DOM_CHILDREN = 3_000;

/**
 * Iteratively flattens pathological HTML/XML DOM nesting beyond `maxDepth` (e.g. 50,000 nested tags)
 * while hoisting leaf text, so downstream Cheerio operations (`.clone()`, `.text()`, `.find()`)
 * NEVER trigger `RangeError: Maximum call stack size exceeded`. Of an element with an extreme number of
 * children only the first ones stay. Returns whether any were dropped.
 */
export type CheerioAnyNode = ReturnType<cheerio.CheerioAPI>[number];
type CheerioElement = Extract<CheerioAnyNode, { tagName: string }>;

export function flattenExcessDomDepth(
  root: CheerioAnyNode | undefined,
  maxDepth = MAX_SAFE_DOM_DEPTH,
  maxChildren = MAX_SAFE_DOM_CHILDREN,
): boolean {
  if (!root || !("children" in root) || !Array.isArray(root.children)) return false;
  let dropped = false;
  const stack: Array<{ node: CheerioAnyNode; depth: number }> = [{ node: root, depth: 0 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!;
    if (!("children" in node) || !Array.isArray(node.children) || node.children.length === 0) {
      continue;
    }
    if (node.children.length > maxChildren) {
      node.children.length = maxChildren;
      node.children[maxChildren - 1]!.next = null;
      dropped = true;
    }
    if (depth >= maxDepth) {
      const hoisted: string[] = [];
      let hoistedChars = 0;
      const sub: CheerioAnyNode[] = [];
      for (let i = node.children.length - 1; i >= 0; i--) {
        sub.push(node.children[i]!);
      }
      while (sub.length > 0 && hoistedChars < 4_000) {
        const cur = sub.pop()!;
        if (cur.type === "text") {
          const data = String((cur as { data?: string }).data ?? "");
          if (data) {
            hoisted.push(data);
            hoistedChars += data.length;
          }
        } else if (cur.type === "tag") {
          const el = cur as CheerioElement;
          const tag = String(el.name ?? "").toLowerCase();
          if (
            tag === "script" ||
            tag === "style" ||
            tag === "noscript" ||
            tag === "svg" ||
            tag === "template"
          ) {
            continue;
          }
          if (Array.isArray(el.children)) {
            for (let i = el.children.length - 1; i >= 0; i--) {
              sub.push(el.children[i]!);
            }
          }
        } else if ("children" in cur && Array.isArray(cur.children)) {
          for (let i = cur.children.length - 1; i >= 0; i--) {
            sub.push(cur.children[i]!);
          }
        }
      }
      if (hoisted.length > 0) {
        const textNode = {
          type: "text",
          data: hoisted.join(" ").slice(0, 4_000),
          parent: node,
          prev: null,
          next: null,
        } as unknown as CheerioAnyNode;
        (node as CheerioElement).children = [textNode] as unknown as CheerioElement["children"];
      } else {
        (node as CheerioElement).children = [];
      }
      continue;
    }
    for (let i = node.children.length - 1; i >= 0; i--) {
      const ch = node.children[i];
      if (ch && "children" in ch) {
        stack.push({ node: ch, depth: depth + 1 });
      }
    }
  }
  return dropped;
}

/** Long lists are worth reading to the end; past this a page is not a list any more. */
const MAX_LIST_CHILDREN = 20_000;

/** Parses a page whose author may want it to be slow: nesting and width are cut before anything looks at it. */
export function loadPage(html: string, opts: { xml?: boolean; maxChildren?: number } = {}): cheerio.CheerioAPI {
  const $ = cheerio.load(html, opts.xml ? { xmlMode: true } : undefined);
  flattenExcessDomDepth($.root()[0], undefined, opts.maxChildren ?? MAX_LIST_CHILDREN);
  return $;
}
