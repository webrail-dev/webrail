import { execFile } from "node:child_process";
import crypto from "node:crypto";
import http from "node:http";
import net from "node:net";
import type { Browser, BrowserContext, Page } from "playwright";
import {
  assertSafePublicUrlWithIps,
  isLocalhostAllowedByEnv,
  type VerifiedPublicUrl,
} from "./net-guard.js";

/**
 * Loopback forward proxy that every browser webrail launches sends its traffic through.
 *
 * The page guards validate a hostname with Node's resolver, but Chromium would then resolve the
 * same name again before connecting, so a DNS answer that changes in between could still reach a
 * private address. Here the check and the connection share one lookup: the target is validated and
 * the socket is opened to exactly that verified IP. It also covers traffic the page guards cannot
 * intercept, such as WebSockets opened inside a Worker.
 *
 * Nothing that passes through is logged or buffered.
 */

const PROXY_HOST = "127.0.0.1";
const CONNECT_TIMEOUT_MS = 15_000;
const CONNECT_STAGGER_MS = 300;
const MAX_CONNECT_ADDRESSES = 6;
/** Long enough for quiet WebSockets and streams; sockets also die with the browser. */
const IDLE_TIMEOUT_MS = 10 * 60_000;
const MAX_HEADER_BYTES = 256 * 1024;

/** WebRTC would otherwise send UDP straight to any address, around the proxy. */
const NO_DIRECT_UDP_ARGS = [
  "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
  "--webrtc-ip-handling-policy=disable_non_proxied_udp",
];

/**
 * Google's servers name the browser details they want while the connection opens (an ACCEPT_CH frame),
 * and Chromium then starts the request again. Playwright answers this proxy's password request by
 * watching every request, and the restarted one is never let go: Google pages stay blank, and so does
 * every "Continue with Google". Chromium reads only the last `--disable-features`, so the ones
 * Playwright turns off are repeated here. `security-browser-egress.test.ts` compares them with the installed version.
 */
export const DISABLED_FEATURES = [
  "AcceptCHFrame",
  "AvoidUnnecessaryBeforeUnloadCheckSync",
  "DestroyProfileOnBrowserClose",
  "HttpsUpgrades",
  "HttpsFirstBalancedModeAutoEnable",
  "LensOverlay",
  "MediaRouter",
  "PaintHolding",
  "SuppressFullscreenFromUnfocusedView",
  "ThirdPartyStoragePartitioning",
  "AvoidCorsURLLoaderRestartOnRedirect",
  "TcpPortRandomizationWin",
  "OptimizationHints",
  "NetworkTimeServiceQuerying",
  "AimEnabled",
  "PreconnectToSearch",
  "msForceBrowserSignIn",
  "msEdgeUpdateLaunchServicesPreferredVersion",
] as const;

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
]);

/**
 * Gives the browser the password of its proxy before it opens a site. A site with a service worker in the
 * saved profile connects through that worker, and Playwright answers no password request there: the first
 * page of every start failed with ERR_INVALID_AUTH_CREDENTIALS. Once it is known it serves everybody.
 */
export async function introduceProxy(page: Page, egress: EgressProxy): Promise<void> {
  await page.goto(egress.readyUrl, { waitUntil: "commit", timeout: 5000 }).catch(() => {});
  await page.goto("about:blank", { timeout: 5000 }).catch(() => {});
}

export interface EgressProxy {
  /** Pass as `proxy` to `chromium.launch()` / `launchPersistentContext()`. */
  readonly proxy: { server: string; username: string; password: string; bypass: string };
  /** A page the proxy answers itself. No such host exists, and no site can know its name. */
  readonly readyUrl: string;
  /** Extra Chromium flags that belong with it. */
  readonly args: readonly string[];
  /**
   * Allows loopback targets until the returned function is called. Held by page guards that were
   * explicitly created with `allowLocalhost: true`; otherwise the process-level rule applies.
   */
  allowLoopback: () => () => void;
  /** Asked about every address before a connection is opened, also after a redirect. What it throws refuses it. Ends with the returned function. */
  addGuard: (check: (url: string) => void) => () => void;
  /** Ties the proxy to the browser that uses it: it shuts down when the browser goes away. */
  bindTo: (owner: Browser | BrowserContext) => void;
  close: () => void;
}

/** An HTTP proxy the user already has configured, which outbound traffic must keep using. */
export interface UpstreamProxy {
  http?: URL;
  https?: URL;
  noProxy: string[];
}

export type UpstreamProxySetting =
  | { kind: "none" }
  | { kind: "chain"; upstream: UpstreamProxy }
  /** PAC scripts, SOCKS, or OS settings we cannot reproduce: leave the browser on them. */
  | { kind: "leave-to-browser" };

const proxiesByOwner = new WeakMap<object, EgressProxy>();

/** The proxy behind a context, or undefined when webrail did not launch that browser. */
export function getEgressProxy(context: BrowserContext): EgressProxy | undefined {
  const direct = proxiesByOwner.get(context);
  if (direct) return direct;
  const browser = typeof context.browser === "function" ? context.browser() : null;
  return browser ? proxiesByOwner.get(browser) : undefined;
}

/**
 * Opens a socket to one of the already verified addresses. Later addresses are tried in parallel
 * after a short delay so a broken IPv6 route does not stall the page.
 */
function dialVerified(ips: VerifiedPublicUrl["resolvedIps"], port: number): Promise<net.Socket> {
  const targets = ips.slice(0, MAX_CONNECT_ADDRESSES);
  return new Promise((resolve, reject) => {
    const pending = new Set<net.Socket>();
    let next = 0;
    let settled = false;
    let stagger: NodeJS.Timeout | undefined;
    const finish = (winner: net.Socket | null, err?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(stagger);
      clearTimeout(deadline);
      for (const s of pending) if (s !== winner) s.destroy();
      if (winner) resolve(winner);
      else reject(err ?? new Error("CONNECT_FAILED"));
    };
    const deadline = setTimeout(
      () => finish(null, new Error("CONNECT_TIMEOUT")),
      CONNECT_TIMEOUT_MS,
    );
    deadline.unref();
    const tryNext = () => {
      clearTimeout(stagger);
      const ip = targets[next++];
      if (settled || !ip) return;
      const socket = net.connect({
        host: ip.address,
        family: ip.family,
        port,
        allowHalfOpen: true,
      });
      socket.unref();
      pending.add(socket);
      socket.once("connect", () => finish(socket));
      socket.on("error", (err) => {
        pending.delete(socket);
        if (settled) return;
        if (next < targets.length) tryNext();
        else if (pending.size === 0) finish(null, err);
      });
      if (next < targets.length) {
        stagger = setTimeout(tryNext, CONNECT_STAGGER_MS);
        stagger.unref();
      }
    };
    tryNext();
  });
}

function parseHttpProxyUrl(raw: string | undefined): URL | "unsupported" | undefined {
  const value = raw?.trim();
  if (!value) return undefined;
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `http://${value}`);
    return url.protocol === "http:" && url.hostname ? url : "unsupported";
  } catch {
    return "unsupported";
  }
}

function toSetting(
  httpRaw: string | undefined,
  httpsRaw: string | undefined,
  noProxy: string[],
): UpstreamProxySetting {
  const httpUrl = parseHttpProxyUrl(httpRaw);
  const httpsUrl = parseHttpProxyUrl(httpsRaw);
  if (httpUrl === "unsupported" || httpsUrl === "unsupported") return { kind: "leave-to-browser" };
  if (!httpUrl && !httpsUrl) return { kind: "none" };
  return { kind: "chain", upstream: { http: httpUrl, https: httpsUrl, noProxy } };
}

/** Same variables Chromium reads on Linux; `all_proxy` wins over the per-scheme ones there. */
export function upstreamFromEnv(env: NodeJS.ProcessEnv): UpstreamProxySetting {
  const read = (name: string) => env[name]?.trim() || env[name.toUpperCase()]?.trim() || undefined;
  const all = read("all_proxy");
  const noProxy = (read("no_proxy") ?? "").split(/[,;\s]+/).filter(Boolean);
  return toSetting(all ?? read("http_proxy"), all ?? read("https_proxy"), noProxy);
}

/** Parses `scutil --proxy` (macOS system proxy settings, which Chromium follows there). */
export function upstreamFromScutil(output: string): UpstreamProxySetting {
  const read = (key: string) => output.match(new RegExp(`^\\s*${key} : (.+)$`, "m"))?.[1]?.trim();
  if (read("ProxyAutoConfigEnable") === "1" || read("ProxyAutoDiscoveryEnable") === "1") {
    return { kind: "leave-to-browser" };
  }
  const endpoint = (scheme: "HTTP" | "HTTPS") => {
    const host = read(`${scheme}Proxy`);
    if (read(`${scheme}Enable`) !== "1" || !host) return undefined;
    return `${net.isIPv6(host) ? `[${host}]` : host}:${read(`${scheme}Port`) ?? "80"}`;
  };
  const exceptions = output.match(/ExceptionsList : <array> \{([^}]*)\}/)?.[1] ?? "";
  const noProxy = [...exceptions.matchAll(/^\s*\d+ : (.+)$/gm)].map((m) => m[1]!.trim());
  const setting = toSetting(endpoint("HTTP"), endpoint("HTTPS"), noProxy);
  return setting.kind === "none" && read("SOCKSEnable") === "1"
    ? { kind: "leave-to-browser" }
    : setting;
}

/** Any enabled WinINET proxy or PAC URL is left to the browser. */
export function upstreamFromWindowsRegistry(output: string): UpstreamProxySetting {
  const enabled =
    /^\s*ProxyEnable\s+REG_DWORD\s+0x0*1\s*$/im.test(output) ||
    /^\s*AutoConfigURL\s+REG_\w+\s+\S/im.test(output);
  return enabled ? { kind: "leave-to-browser" } : { kind: "none" };
}

function readCommand(file: string, args: string[]): Promise<string> {
  return new Promise((resolve) => {
    execFile(file, args, { timeout: 2_000, windowsHide: true }, (err, stdout) =>
      resolve(err ? "" : stdout),
    );
  });
}

/** `--proxy-server` replaces whatever proxy the browser would have used, so find that one first. */
async function detectUpstreamProxy(): Promise<UpstreamProxySetting> {
  if (process.platform === "darwin") {
    return upstreamFromScutil(await readCommand("/usr/sbin/scutil", ["--proxy"]));
  }
  if (process.platform === "win32") {
    return upstreamFromWindowsRegistry(
      await readCommand("reg", [
        "query",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
      ]),
    );
  }
  return upstreamFromEnv(process.env);
}

export function isUpstreamBypassed(host: string, noProxy: string[]): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return noProxy.some((raw) => {
    if (raw === "*") return true;
    const rule = raw.toLowerCase().replace(/^\*?\.?/, "").replace(/:\d+$/, "");
    return Boolean(rule) && (h === rule || h.endsWith(`.${rule}`));
  });
}

function upstreamAuthHeader(upstream: URL): string | undefined {
  if (!upstream.username) return undefined;
  const pair = `${decodeURIComponent(upstream.username)}:${decodeURIComponent(upstream.password)}`;
  return `Basic ${Buffer.from(pair).toString("base64")}`;
}

function upstreamEndpoint(upstream: URL): { host: string; port: number } {
  return {
    host: upstream.hostname.replace(/^\[|\]$/g, ""),
    port: Number(upstream.port || 80),
  };
}

function connectThroughUpstream(upstream: URL, authority: string): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const auth = upstreamAuthHeader(upstream);
    const req = http.request({
      ...upstreamEndpoint(upstream),
      method: "CONNECT",
      path: authority,
      agent: false,
      headers: { host: authority, ...(auth ? { "proxy-authorization": auth } : {}) },
      timeout: CONNECT_TIMEOUT_MS,
    });
    req.on("socket", (s) => s.unref());
    req.once("connect", (res, socket, head) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error("UPSTREAM_PROXY_REFUSED"));
        return;
      }
      if (head.length > 0) socket.unshift(head);
      resolve(socket as net.Socket);
    });
    req.once("response", (res) => {
      res.destroy();
      reject(new Error("UPSTREAM_PROXY_REFUSED"));
    });
    req.once("timeout", () => req.destroy(new Error("CONNECT_TIMEOUT")));
    req.on("error", reject);
    req.end();
  });
}

function withoutHopByHop(rawHeaders: string[], keepConnection = false): string[] {
  const out: string[] = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = rawHeaders[i]!.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(name) && !(keepConnection && name === "connection")) continue;
    out.push(rawHeaders[i]!, rawHeaders[i + 1]!);
  }
  return out;
}

/** `http://host/path?q` -> `/path?q`, otherwise untouched. */
function originForm(absoluteUrl: string): string {
  const rest = absoluteUrl.replace(/^[a-z]+:\/\/[^/?#]*/i, "").replace(/#.*$/, "");
  return rest.startsWith("/") ? rest : `/${rest}`;
}

function relay(a: net.Socket, b: net.Socket): void {
  for (const [from, to] of [
    [a, b],
    [b, a],
  ] as const) {
    from.setNoDelay(true);
    from.setTimeout(IDLE_TIMEOUT_MS, () => from.destroy());
    from.on("error", () => to.destroy());
    from.on("close", () => to.destroy());
    from.pipe(to);
  }
}

/**
 * Starts a proxy for one browser. Returns null only when the OS is configured with a proxy we
 * cannot chain to; the page guards then check the browser's actual remote address instead.
 */
export async function startEgressProxy(
  opts: { upstream?: UpstreamProxySetting } = {},
): Promise<EgressProxy | null> {
  const setting = opts.upstream ?? (await detectUpstreamProxy());
  if (setting.kind === "leave-to-browser") return null;
  const upstream = setting.kind === "chain" ? setting.upstream : null;

  const readyUrl = `http://${crypto.randomBytes(16).toString("hex")}.invalid/`;
  const username = crypto.randomBytes(12).toString("hex");
  const password = crypto.randomBytes(24).toString("hex");
  const digest = (value: string) => crypto.createHash("sha256").update(value).digest();
  const expectedAuth = digest(
    `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`,
  );
  const isAuthorized = (req: http.IncomingMessage): boolean =>
    crypto.timingSafeEqual(digest(req.headers["proxy-authorization"] ?? ""), expectedAuth);

  const sockets = new Set<net.Socket>();
  let closed = false;
  const track = (socket: net.Socket): net.Socket => {
    socket.unref();
    socket.on("error", () => {});
    if (closed) {
      socket.destroy();
    } else {
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
    }
    return socket;
  };

  let loopbackLeases = 0;
  const guards = new Set<(url: string) => void>();
  const verify = async (url: string): Promise<VerifiedPublicUrl> => {
    for (const check of guards) check(url);
    return assertSafePublicUrlWithIps(url, {
      allowLocalhost: isLocalhostAllowedByEnv() || loopbackLeases > 0,
    });
  };
  const upstreamFor = (verified: VerifiedPublicUrl, scheme: "http" | "https"): URL | undefined => {
    const isLoopback = verified.resolvedIps.some((ip) => /^(?:127\.|::1$)/.test(ip.address));
    if (!upstream || isLoopback || isUpstreamBypassed(verified.url.hostname, upstream.noProxy)) {
      return undefined;
    }
    return upstream[scheme];
  };
  /** Validates, then opens a raw byte pipe to the target (directly, or via the user's proxy). */
  const openTunnel = async (
    url: string,
    port: number,
    scheme: "http" | "https",
  ): Promise<net.Socket> => {
    const verified = await verify(url);
    const via = upstreamFor(verified, scheme);
    return track(
      via
        ? await connectThroughUpstream(via, `${verified.url.hostname}:${port}`)
        : await dialVerified(verified.resolvedIps, port),
    );
  };

  const server = http.createServer({ maxHeaderSize: MAX_HEADER_BYTES });
  server.on("connection", track);

  const refuse = (socket: net.Socket, status: string, extra = "") => {
    socket.resume(); // read to the end, or the socket never finishes closing
    socket.end(`HTTP/1.1 ${status}\r\n${extra}Content-Length: 0\r\nConnection: close\r\n\r\n`);
  };
  const refuseUnauthorized = (socket: net.Socket) =>
    refuse(
      socket,
      "407 Proxy Authentication Required",
      'Proxy-Authenticate: Basic realm="proxy"\r\n',
    );

  server.on("connect", async (req: http.IncomingMessage, client: net.Socket, head: Buffer) => {
    if (!isAuthorized(req)) return refuseUnauthorized(client);
    const target = /^(\[[0-9a-f:.]+\]|[^\s:/?#@[\]]+):(\d{1,5})$/i.exec(req.url ?? "");
    const port = Number(target?.[2]);
    if (!target || port < 1 || port > 65_535) return refuse(client, "400 Bad Request");
    try {
      const remote = await openTunnel(
        `https://${target[1]}:${port}/`,
        port,
        port === 80 ? "http" : "https",
      );
      if (client.destroyed) {
        remote.destroy();
        return;
      }
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length > 0) remote.write(head);
      relay(client, remote);
    } catch {
      refuse(client, "502 Bad Gateway");
    }
  });

  server.on("request", async (req: http.IncomingMessage, res: http.ServerResponse) => {
    // One request per connection: Chromium silently re-sends a request, POST included, when a reused
    // connection drops, and dropping the connection is how a refused target is reported below.
    res.shouldKeepAlive = false;
    if (!isAuthorized(req)) {
      res.writeHead(407, { "proxy-authenticate": 'Basic realm="proxy"', "content-length": "0" });
      res.end();
      return;
    }
    const rawUrl = req.url ?? "";
    if (rawUrl === readyUrl) {
      res.writeHead(200, { "content-type": "text/html", "cache-control": "no-store" });
      res.end("<!doctype html>");
      return;
    }
    if (!/^http:\/\//i.test(rawUrl)) {
      res.writeHead(400, { "content-length": "0" });
      res.end();
      return;
    }
    // A dropped connection reaches the page as a network error, not as a document with a status.
    const fail = () => req.socket.destroy();
    try {
      const verified = await verify(rawUrl);
      const via = upstreamFor(verified, "http");
      const viaAuth = via && upstreamAuthHeader(via);
      const socket = track(
        via
          ? net.connect(upstreamEndpoint(via))
          : await dialVerified(verified.resolvedIps, Number(verified.url.port || 80)),
      );
      if (req.socket.destroyed) {
        socket.destroy();
        return;
      }
      socket.setTimeout(IDLE_TIMEOUT_MS, () => socket.destroy());
      const outgoing = http.request({
        createConnection: () => socket,
        method: req.method,
        path: via ? rawUrl : originForm(rawUrl),
        // A flat name/value array is sent as is, which keeps the browser's header order and case.
        headers: [
          ...withoutHopByHop(req.rawHeaders),
          ...(viaAuth ? ["Proxy-Authorization", viaAuth] : []),
        ],
        maxHeaderSize: MAX_HEADER_BYTES,
        // Browsers accept sloppy headers from old servers. Each connection carries one exchange,
        // so lenient parsing cannot desynchronise anything.
        insecureHTTPParser: true,
      });
      outgoing.on("error", fail);
      outgoing.on("response", (incoming) => {
        incoming.on("error", fail);
        // Only this proxy may ask the browser for proxy credentials.
        if (incoming.statusCode === 407) return fail();
        try {
          res.writeHead(
            incoming.statusCode ?? 502,
            incoming.statusMessage,
            withoutHopByHop(incoming.rawHeaders),
          );
        } catch {
          return fail();
        }
        res.flushHeaders();
        incoming.pipe(res);
      });
      res.on("close", () => socket.destroy());
      req.pipe(outgoing);
    } catch {
      fail();
    }
  });

  // Chromium tunnels `ws://` through CONNECT; this covers clients that send an absolute-form upgrade.
  server.on("upgrade", async (req: http.IncomingMessage, client: net.Socket, head: Buffer) => {
    if (!isAuthorized(req)) return refuseUnauthorized(client);
    const httpUrl = (req.url ?? "").replace(/^ws:/i, "http:");
    if (!/^http:\/\//i.test(httpUrl)) return refuse(client, "400 Bad Request");
    try {
      const port = Number(new URL(httpUrl).port || 80);
      const remote = await openTunnel(httpUrl, port, "http");
      if (client.destroyed) {
        remote.destroy();
        return;
      }
      const headers = withoutHopByHop(req.rawHeaders, true);
      let requestHead = `${req.method} ${originForm(httpUrl)} HTTP/1.1\r\n`;
      for (let i = 0; i < headers.length; i += 2) {
        requestHead += `${headers[i]}: ${headers[i + 1]}\r\n`;
      }
      remote.write(`${requestHead}\r\n`, "latin1");
      if (head.length > 0) remote.write(head);
      relay(client, remote);
    } catch {
      refuse(client, "502 Bad Gateway");
    }
  });
  server.on("clientError", (_err, socket) => socket.destroy());

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, PROXY_HOST, () => {
      server.off("error", reject);
      resolve();
    });
  });
  server.on("error", () => {});
  server.unref();
  const { port: listenPort } = server.address() as net.AddressInfo;

  const close = () => {
    if (closed) return;
    closed = true;
    server.close();
    for (const socket of sockets) socket.destroy();
  };

  const handle: EgressProxy = {
    proxy: {
      server: `http://${PROXY_HOST}:${listenPort}`,
      username,
      password,
      // Removes Chromium's built-in rule that loopback targets skip the proxy.
      bypass: "<-loopback>",
    },
    readyUrl,
    args: [...NO_DIRECT_UDP_ARGS, `--disable-features=${DISABLED_FEATURES.join(",")}`],
    allowLoopback: () => {
      loopbackLeases++;
      let released = false;
      return () => {
        if (released) return;
        released = true;
        loopbackLeases--;
      };
    },
    addGuard: (check) => {
      guards.add(check);
      return () => void guards.delete(check);
    },
    bindTo: (owner) => {
      proxiesByOwner.set(owner, handle);
      if ("newContext" in owner) owner.once("disconnected", close);
      else owner.once("close", close);
    },
    close,
  };
  return handle;
}
