import type { Page, Request } from "playwright";

/** Requests that can bring in content. Images, fonts, beacons and open streams are ignored. */
const CONTENT_REQUESTS = new Set(["document", "script", "xhr", "fetch"]);
/** A request open for longer than this is a long poll, not page content. */
const LONG_POLL_MS = 3_000;
const POLL_MS = 60;

export interface SettleOptions {
  /** Shortest wait, for changes that need no network. */
  minMs?: number;
  /** The page must stay quiet for this long. */
  quietMs?: number;
  maxMs?: number;
}

export interface PageActivity {
  settle: (opts?: SettleOptions) => Promise<void>;
  /** For how long the page has asked for nothing. 0 while an answer is still to come, for up to `openForMs`. */
  quietFor: (openForMs?: number) => number;
  dispose: () => void;
}

/** True while the visible page still shows a loading text, a busy region, or a value placeholder. */
function showsPendingContent(): boolean {
  // Collected first and measured once, because a named inner function would not survive bundling.
  const waiting: Element[] = Array.from(document.querySelectorAll("[aria-busy='true']")).slice(0, 20);
  const walker = document.createTreeWalker(document.body ?? document.documentElement, NodeFilter.SHOW_TEXT);
  for (let i = 0; i < 6000 && walker.nextNode(); i++) {
    const text = (walker.currentNode.nodeValue ?? "").trim();
    if (!text || text.length > 70) continue;
    if (/^(?:-{2,}(?:[.:,]-+)*|\.{3}|…)\s*%?$|^(?:loading|fetching|please wait)(?![a-z])|^(?:\uBD88\uB7EC\uC624\uB294 \uC911|\uB85C\uB529|\u8AAD\u307F\u8FBC\u307F\u4E2D|\u52A0\u8F7D\u4E2D)/i.test(text)) {
      const el = walker.currentNode.parentElement;
      if (el && !/^(?:SCRIPT|STYLE|NOSCRIPT|TEMPLATE|BUTTON)$/.test(el.tagName)) waiting.push(el);
    }
  }
  return waiting.some((el) => {
    const r = el.getBoundingClientRect();
    return r.width > 1 && r.height > 1 && getComputedStyle(el).visibility !== "hidden";
  });
}

/**
 * Waits for content instead of a fixed delay: a page is ready once its content requests have
 * finished and it no longer shows a placeholder, or once `maxMs` has passed.
 */
export function trackPageActivity(page: Page): PageActivity {
  const open = new Map<Request, number>();
  let lastChange = Date.now();
  const onRequest = (req: Request) => {
    if (!CONTENT_REQUESTS.has(req.resourceType())) return;
    open.set(req, Date.now());
    lastChange = Date.now();
  };
  const onDone = (req: Request) => {
    if (open.delete(req)) lastChange = Date.now();
  };
  page.on("request", onRequest);
  page.on("requestfinished", onDone);
  page.on("requestfailed", onDone);

  return {
    settle: async ({ minMs = 150, quietMs = 200, maxMs = 6_000 } = {}) => {
      const startedAt = Date.now();
      await page.waitForTimeout(minMs);
      while (!page.isClosed() && Date.now() - startedAt < maxMs) {
        const now = Date.now();
        const busy = [...open.values()].some((since) => now - since < LONG_POLL_MS);
        const quietFor = now - lastChange;
        if (!busy && quietFor >= quietMs) {
          // A placeholder with no traffic behind it is probably real text, so stop after a moment.
          if (quietFor >= 1_500 || !(await page.evaluate(showsPendingContent).catch(() => false))) return;
        }
        await page.waitForTimeout(POLL_MS);
      }
    },
    quietFor: (openForMs = LONG_POLL_MS) => {
      const now = Date.now();
      return [...open.values()].some((since) => now - since < openForMs) ? 0 : now - lastChange;
    },
    dispose: () => {
      page.off("request", onRequest);
      page.off("requestfinished", onDone);
      page.off("requestfailed", onDone);
      open.clear();
    },
  };
}

/**
 * The page as it is drawn, as text. A script can put a link inside a link, which HTML has no words for:
 * read again, the outer one ends where the inner one begins, and every row of a list falls apart. So the
 * inner one is written as a plain element.
 */
export async function drawnHtml(page: Page): Promise<string> {
  const whole =
    typeof page.evaluate !== "function"
      ? null
      : await page
          .evaluate(() => {
            if (!document.querySelector("a a, button button")) return null;
            // A document of its own, where nothing is loaded and no element of the page starts to work.
            const copy = document.implementation.createHTMLDocument("").importNode(document.documentElement, true);
            for (const inner of Array.from(copy.querySelectorAll("a a, button button"))) {
              const plain = copy.ownerDocument.createElement("span");
              for (const attribute of Array.from(inner.attributes)) plain.setAttributeNode(attribute.cloneNode() as Attr);
              plain.append(...Array.from(inner.childNodes));
              inner.replaceWith(plain);
            }
            return `<!DOCTYPE html>${copy.outerHTML}`;
          })
          .catch(() => null);
  return typeof whole === "string" ? whole : page.content();
}
