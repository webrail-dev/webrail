import { chromium, type Browser, type BrowserContext, type Page } from "playwright";

export interface CompactAxNode {
  ref: string;
  role: string;
  name: string;
  href?: string;
  inputType?: string;
  disabled?: boolean;
}

export interface CompactAxSnapshot {
  url: string;
  title: string;
  nodeCount: number;
  estimatedTokens: number;
  nodes: CompactAxNode[];
  compactText: string;
}

export interface LocalCdpConnection {
  browser: Browser;
  context: BrowserContext;
  page: Page;
  cdpUrl: string;
  /** Closes ONLY the tab opened by webrail and disconnects cleanly without killing user's Chrome. */
  release: () => Promise<void>;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

/**
 * Strictly validates that a Chrome DevTools Protocol (CDP) endpoint is loopback-only.
 * Blocks remote hosts, credentials in URL, non-http/ws protocols, and invalid ports
 * so `--cdp` / `WEBRAIL_CDP_URL` can never be abused as an SSRF or remote-hijack primitive.
 */
export function assertSafeLocalCdpUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("CDP_URL_UNSAFE: empty CDP URL");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`CDP_URL_UNSAFE: invalid CDP URL "${trimmed}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "ws:") {
    throw new Error(
      `CDP_URL_UNSAFE: protocol "${parsed.protocol}" is not allowed (only local http: or ws: permitted)`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Error("CDP_URL_UNSAFE: embedded credentials in CDP URL are forbidden");
  }
  const host = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new Error(
      `CDP_URL_UNSAFE: non-loopback CDP host "${host}" is blocked. Only 127.0.0.1, localhost, or [::1] are permitted.`,
    );
  }
  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error(`CDP_URL_UNSAFE: invalid port "${parsed.port}"`);
    }
  }
  return parsed.toString();
}

export function resolveConfiguredCdpUrl(explicit?: string): string | undefined {
  const raw = explicit?.trim() || process.env.WEBRAIL_CDP_URL?.trim();
  if (!raw) return undefined;
  return assertSafeLocalCdpUrl(raw);
}

/**
 * Attaches to the user's already-running local Chrome over CDP (e.g. `http://127.0.0.1:9222`),
 * reusing their logged-in browser context in a fresh dedicated tab.
 * Calling `release()` closes ONLY the tab opened by webrail and never kills the user's Chrome.
 */
export async function connectToLocalCdp(
  rawCdpUrl: string,
  opts: { timeoutMs?: number } = {},
): Promise<LocalCdpConnection> {
  const safeUrl = assertSafeLocalCdpUrl(rawCdpUrl);
  const browser = await chromium.connectOverCDP(safeUrl, {
    timeout: opts.timeoutMs ?? 8000,
  });
  const contexts = browser.contexts();
  const context = contexts[0] ?? (await browser.newContext({ viewport: { width: 1280, height: 860 } }));
  const page = await context.newPage();

  let released = false;
  const release = async () => {
    if (released) return;
    released = true;
    await page.close().catch(() => {});
    // On connectOverCDP, Playwright's browser.close() disconnects the CDP session cleanly
    // without terminating the externally launched Chrome process.
    await browser.close().catch(() => {});
  };

  return { browser, context, page, cdpUrl: safeUrl, release };
}

/**
 * Extracts an ultra-compact interactive & semantic Accessibility-Tree snapshot from a live Page.
 * Produces ~500-2,000 tokens (instead of 50k-100k raw DOM HTML) with stable `[e1]..[eN]` refs.
 */
export async function captureCompactAxTree(
  page: Page,
  opts: { maxNodes?: number } = {},
): Promise<CompactAxSnapshot> {
  const maxNodes = Math.max(10, Math.min(opts.maxNodes ?? 80, 200));
  const url = page.url();
  const title = await page.title().catch(() => "");

  const rawNodes = await page
    .evaluate((limit: number) => {
      const selector = [
        "h1",
        "h2",
        "h3",
        "a[href]",
        "button",
        "input",
        "select",
        "textarea",
        "[role='button']",
        "[role='link']",
        "[role='textbox']",
        "[role='searchbox']",
        "[role='combobox']",
        "[role='tab']",
        "[role='menuitem']",
      ].join(",");

      const results: Array<{
        role: string;
        name: string;
        href?: string;
        inputType?: string;
        disabled?: boolean;
      }> = [];
      const seen = new Set<string>();
      const els = document.querySelectorAll(selector);

      for (let i = 0; i < els.length && results.length < limit; i++) {
        const el = els[i] as HTMLElement;
        const style = window.getComputedStyle(el);
        if (
          style.display === "none" ||
          style.visibility === "hidden" ||
          parseFloat(style.opacity || "1") === 0
        ) {
          continue;
        }
        const rect = el.getBoundingClientRect();
        if (rect.width < 2 || rect.height < 2) continue;

        const tag = el.tagName.toLowerCase();
        const explicitRole = el.getAttribute("role");
        let role = explicitRole || tag;
        if (!explicitRole) {
          if (tag === "a") role = "link";
          else if (tag === "input") {
            const t = (el.getAttribute("type") || "text").toLowerCase();
            if (t === "hidden") continue;
            role = t === "submit" || t === "button" ? "button" : t === "search" ? "searchbox" : "textbox";
          } else if (tag === "textarea") role = "textbox";
          else if (tag === "select") role = "combobox";
          else if (/^h[1-3]$/.test(tag)) role = "heading";
        }

        const ariaLabel = el.getAttribute("aria-label") || "";
        const placeholder = el.getAttribute("placeholder") || "";
        const inner = (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
        const name = (ariaLabel || inner || placeholder || el.getAttribute("title") || "")
          .replace(/\s+/g, " ")
          .trim()
          .slice(0, 100);
        if (!name && role !== "textbox" && role !== "searchbox") continue;

        const href =
          tag === "a" ? (el as HTMLAnchorElement).href || undefined : undefined;
        const inputType =
          tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : undefined;
        const disabled =
          (el as HTMLButtonElement).disabled === true ||
          el.getAttribute("aria-disabled") === "true"
            ? true
            : undefined;

        const dedupeKey = `${role}|${name}|${href ?? ""}`;
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);

        results.push({
          role,
          name: name || `[${inputType ?? role}]`,
          ...(href ? { href } : {}),
          ...(inputType ? { inputType } : {}),
          ...(disabled ? { disabled } : {}),
        });
      }
      return results;
    }, maxNodes)
    .catch(() => []);

  const nodes: CompactAxNode[] = rawNodes.map((n, idx) => ({
    ref: `e${idx + 1}`,
    ...n,
  }));

  const lines = [
    `# ${title || url}`,
    `url: ${url}`,
    ...nodes.map((n) => {
      const extra = n.href ? ` (${n.href})` : n.inputType ? ` [${n.inputType}]` : "";
      const dis = n.disabled ? " [disabled]" : "";
      return `[${n.ref}] ${n.role}: ${n.name}${extra}${dis}`;
    }),
  ];
  const compactText = lines.join("\n");
  const estimatedTokens = Math.max(1, Math.ceil(compactText.length / 4));

  return {
    url,
    title,
    nodeCount: nodes.length,
    estimatedTokens,
    nodes,
    compactText,
  };
}
