import { chromium, type Browser, type BrowserContext, type Page } from "playwright";
import { assertSafePublicUrl } from "./net-guard.js";
import {
  isSensitiveParamKey,
  isSensitiveSecretValue,
  scrubUrlPathTokens,
} from "../schema/blueprint.js";

function scrubUrlForAxSnapshot(rawUrl: string): string {
  if (!rawUrl || rawUrl === "about:blank") return rawUrl;
  try {
    const pathScrubbed = scrubUrlPathTokens(rawUrl).urlTemplate;
    const u = new URL(pathScrubbed);
    let mutated = pathScrubbed !== rawUrl;
    for (const [k, v] of Array.from(u.searchParams.entries())) {
      if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
        u.searchParams.set(k, "[REDACTED]");
        mutated = true;
      }
    }
    return mutated ? u.toString() : rawUrl;
  } catch {
    return rawUrl;
  }
}

export interface CompactAxNode {
  ref: string;
  role: string;
  name: string;
  href?: string;
  inputType?: string;
  valuePreview?: string;
  disabled?: boolean;
  isSensitiveField?: boolean;
}

export interface CompactAxSnapshot {
  url: string;
  title: string;
  nodeCount: number;
  estimatedTokens: number;
  nodes: CompactAxNode[];
  /** Short visible main-area text snippet (~280 chars) so agents see confirmation/status banners without screenshots. */
  visibleTextSnippet?: string;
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
 * Validates `/json/version`'s `webSocketDebuggerUrl` against `assertSafeLocalCdpUrl` so a
 * local HTTP endpoint can never redirect CDP to a non-loopback host.
 * Calling `release()` closes ONLY the tab opened by webrail and never kills the user's Chrome.
 */
export async function connectToLocalCdp(
  rawCdpUrl: string,
  opts: { timeoutMs?: number } = {},
): Promise<LocalCdpConnection> {
  const safeUrl = assertSafeLocalCdpUrl(rawCdpUrl);
  const timeoutMs = opts.timeoutMs ?? 8000;
  let connectEndpoint = safeUrl;

  const parsed = new URL(safeUrl);
  if (parsed.protocol === "http:") {
    const versionUrl = new URL("/json/version", parsed.origin).toString();
    const res = await fetch(versionUrl, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(Math.min(timeoutMs, 5000)),
    });
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`CDP_URL_UNSAFE: HTTP redirect from ${versionUrl} is blocked`);
    }
    if (!res.ok) {
      throw new Error(`CDP_CONNECT_FAILED: ${versionUrl} returned HTTP ${res.status}`);
    }
    const meta = (await res.json()) as { webSocketDebuggerUrl?: unknown };
    if (typeof meta.webSocketDebuggerUrl !== "string" || !meta.webSocketDebuggerUrl.trim()) {
      throw new Error(`CDP_CONNECT_FAILED: ${versionUrl} missing webSocketDebuggerUrl`);
    }
    const safeWsUrl = assertSafeLocalCdpUrl(meta.webSocketDebuggerUrl);
    if (!safeWsUrl.startsWith("ws://")) {
      throw new Error(`CDP_URL_UNSAFE: webSocketDebuggerUrl must use local ws:// protocol`);
    }
    connectEndpoint = safeWsUrl;
  }

  const browser = await chromium.connectOverCDP(connectEndpoint, {
    timeout: timeoutMs,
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
  const rawUrl = page.url();
  const url = scrubUrlForAxSnapshot(rawUrl);
  const title = await page.title().catch(() => "");

  const rawData = await page
    .evaluate((limit: number) => {
      // Clear stale webrail ref markers before stamping fresh [e1]..[eN] refs
      document.querySelectorAll("[data-wr-ref]").forEach((node) => {
        node.removeAttribute("data-wr-ref");
      });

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
        "[role='checkbox']",
        "[role='radio']",
        "[role='switch']",
        "[role='tab']",
        "[role='menuitem']",
        "[role='option']",
      ].join(",");

      const SENSITIVE_FIELD_RE =
        /(?:cc-number|cc-csc|cc-exp|cc[_-]?num|card[-_ ]?num|credit[-_ ]?card|cvv|cvc|verification[_-]?value|security[-_ ]?code|\bpan\b|password|passwd|passcode|otp|totp|ssn|token|api[-_ ]?key|secret|cookie|session|auth|bearer|카드\s*번호|보안\s*코드|유효\s*기간|カード番号|セキュリティコード|卡号|安全码)/i;

      const results: Array<{
        ref: string;
        role: string;
        name: string;
        href?: string;
        inputType?: string;
        valuePreview?: string;
        disabled?: boolean;
        isSensitiveField?: boolean;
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
        let inputType: string | undefined;
        if (!explicitRole) {
          if (tag === "a") role = "link";
          else if (tag === "input") {
            const t = (el.getAttribute("type") || "text").toLowerCase();
            if (t === "hidden") continue;
            inputType = t;
            if (t === "submit" || t === "button") role = "button";
            else if (t === "search") role = "searchbox";
            else if (t === "checkbox") role = "checkbox";
            else if (t === "radio") role = "radio";
            else role = "textbox";
          } else if (tag === "textarea") role = "textbox";
          else if (tag === "select") role = "combobox";
          else if (/^h[1-3]$/.test(tag)) role = "heading";
        } else if (tag === "input") {
          inputType = (el.getAttribute("type") || "text").toLowerCase();
        }

        const elId = el.getAttribute("id");
        let labelText = "";
        if (elId) {
          const lbl = document.querySelector(`label[for="${CSS.escape(elId)}"]`);
          if (lbl) labelText = (lbl.textContent || "").replace(/\s+/g, " ").trim();
        }
        const ariaLabel = el.getAttribute("aria-label") || "";
        const placeholder = el.getAttribute("placeholder") || "";
        const inner = (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
        const name = (ariaLabel || labelText || inner || placeholder || el.getAttribute("title") || el.getAttribute("name") || "")
          .replace(/\s+/g, " ")
          .trim()
          .slice(0, 100);
        if (!name && role !== "textbox" && role !== "searchbox" && role !== "combobox") continue;

        const fieldMeta = [
          el.getAttribute("autocomplete") || "",
          el.getAttribute("name") || "",
          elId || "",
          labelText,
          placeholder,
          ariaLabel,
        ].join(" ");
        const isSensitiveField =
          inputType === "password" || SENSITIVE_FIELD_RE.test(fieldMeta) ? true : undefined;

        let valuePreview: string | undefined;
        if (tag === "input" || tag === "textarea" || tag === "select") {
          if (inputType === "checkbox" || inputType === "radio") {
            valuePreview = (el as HTMLInputElement).checked ? "checked" : "unchecked";
          } else if (!isSensitiveField) {
            const rawVal = ((el as HTMLInputElement).value || "").replace(/\s+/g, " ").trim();
            if (rawVal) valuePreview = rawVal.slice(0, 48);
          }
        }

        const href =
          tag === "a" ? (el as HTMLAnchorElement).href || undefined : undefined;
        const disabled =
          (el as HTMLButtonElement).disabled === true ||
          el.getAttribute("aria-disabled") === "true"
            ? true
            : undefined;

        // Avoid deduping distinct interactive buttons/inputs so every clickable control gets a ref
        const isInteractive = role !== "heading";
        if (!isInteractive) {
          const dedupeKey = `${role}|${name}`;
          if (seen.has(dedupeKey)) continue;
          seen.add(dedupeKey);
        }

        const ref = `e${results.length + 1}`;
        el.setAttribute("data-wr-ref", ref);

        results.push({
          ref,
          role,
          name: name || `[${inputType ?? role}]`,
          ...(href ? { href } : {}),
          ...(inputType ? { inputType } : {}),
          ...(valuePreview ? { valuePreview } : {}),
          ...(disabled ? { disabled } : {}),
          ...(isSensitiveField ? { isSensitiveField } : {}),
        });
      }

      const mainRoot =
        (document.querySelector("main, [role='main'], [role='status'], [role='alert']") as HTMLElement | null) ||
        document.body;
      const visibleTextSnippet = ((mainRoot?.innerText || "").replace(/\s+/g, " ").trim()).slice(0, 280);

      return { nodes: results, visibleTextSnippet };
    }, maxNodes)
    .catch(() => ({ nodes: [] as CompactAxNode[], visibleTextSnippet: "" }));

  const nodes: CompactAxNode[] = rawData.nodes.map((n) => {
    const redactedValue =
      n.valuePreview && isSensitiveSecretValue(n.valuePreview) ? undefined : n.valuePreview;
    return {
      ...n,
      ...(n.href ? { href: scrubUrlForAxSnapshot(n.href) } : {}),
      valuePreview: redactedValue,
    };
  });
  const visibleTextSnippet = rawData.visibleTextSnippet || undefined;

  const lines = [
    `# ${title || url}`,
    `url: ${url}`,
    ...(visibleTextSnippet ? [`text: ${visibleTextSnippet}`] : []),
    ...nodes.map((n) => {
      const extra = n.href
        ? ` (${n.href})`
        : n.inputType
          ? ` [${n.inputType}]`
          : "";
      const val = n.valuePreview ? ` = "${n.valuePreview}"` : "";
      const dis = n.disabled ? " [disabled]" : "";
      return `[${n.ref}] ${n.role}: ${n.name}${extra}${val}${dis}`;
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
    ...(visibleTextSnippet ? { visibleTextSnippet } : {}),
    compactText,
  };
}

/**
 * Installs full-surface SSRF guards on a Playwright/CDP Page:
 * - Blocks http(s) requests (including ping/beacon/fetch/XHR/subresources) to non-public hosts
 * - Intercepts 3xx redirects hop-by-hop when allowLocalhost=false so public -> loopback redirects fail closed
 * - Blocks ws:// and wss:// WebSocket connections to non-public hosts
 * - Guards and tracks any popup tabs spawned by this page so unsafe popups are closed immediately
 *   and all popups are torn down when the parent session closes.
 */
export async function installPageSsrfGuards(
  page: Page,
  opts: {
    allowLocalhost: boolean;
    onNavigationBlock?: (reason: string) => void;
    onPopup?: (popup: Page) => void;
  },
): Promise<{ dispose: () => void }> {
  const allowLocal = opts.allowLocalhost;

  await page.route("**/*", async (route) => {
    const req = route.request();
    const reqUrl = req.url();
    if (!reqUrl || !/^https?:\/\//i.test(reqUrl)) {
      await route.continue().catch(() => {});
      return;
    }
    try {
      await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (req.isNavigationRequest()) {
        opts.onNavigationBlock?.(msg);
      }
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }

    if (allowLocal) {
      await route.continue().catch(() => {});
      return;
    }

    // Check 3xx redirect hops manually when allowLocalhost=false so Chromium never follows a public->private 302
    const rType = req.resourceType();
    if (
      rType === "document" ||
      rType === "fetch" ||
      rType === "xhr" ||
      rType === "ping" ||
      rType === "other" ||
      rType === "sub_frame"
    ) {
      try {
        const res = await route.fetch({ maxRedirects: 0, timeout: 15_000 });
        const st = res.status();
        if (st >= 300 && st < 400) {
          const loc = res.headers()["location"];
          if (loc) {
            const nextUrl = new URL(loc, reqUrl).toString();
            try {
              await assertSafePublicUrl(nextUrl, { allowLocalhost: false });
            } catch (err) {
              const msg = err instanceof Error ? err.message : String(err);
              if (req.isNavigationRequest()) {
                opts.onNavigationBlock?.(msg);
              }
              await route.abort("blockedbyclient").catch(() => {});
              return;
            }
          }
        }
        await route.fulfill({ response: res }).catch(() => {});
        return;
      } catch {
        await route.abort("failed").catch(() => {});
        return;
      }
    }

    await route.continue().catch(() => {});
  });

  if (typeof page.routeWebSocket === "function") {
    await page.routeWebSocket("**/*", async (ws) => {
      const wsUrl = ws.url();
      const httpEquiv = wsUrl.replace(/^ws:/i, "http:").replace(/^wss:/i, "https:");
      try {
        await assertSafePublicUrl(httpEquiv, { allowLocalhost: allowLocal });
        ws.connectToServer();
      } catch {
        ws.close({ code: 1008, reason: "SSRF_BLOCKED" }).catch(() => {});
      }
    });
  }

  const popupHandler = (popup: Page) => {
    opts.onPopup?.(popup);
    void (async () => {
      try {
        await installPageSsrfGuards(popup, {
          allowLocalhost: allowLocal,
          onNavigationBlock: opts.onNavigationBlock,
          onPopup: opts.onPopup,
        });
        const popUrl = popup.url();
        if (popUrl && popUrl !== "about:blank") {
          await assertSafePublicUrl(popUrl, { allowLocalhost: allowLocal });
        }
      } catch {
        await popup.close().catch(() => {});
      }
    })();
  };
  page.on("popup", popupHandler);

  return {
    dispose: () => {
      page.off("popup", popupHandler);
    },
  };
}
