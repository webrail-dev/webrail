import type http from "node:http";
import dns from "node:dns/promises";
import net from "node:net";

/**
 * Loopback access for this repository's own test suite (set in vitest.config.ts). Deliberately not
 * tied to the generic VITEST variable: people run this package inside their own Vitest suites, and
 * that must not switch off a network check.
 */
export function isLoopbackTestMode(): boolean {
  return process.env.WEBRAIL_TEST_LOOPBACK === "true";
}

/** Whether loopback targets are allowed when a caller passes no explicit setting. */
export function isLocalhostAllowedByEnv(): boolean {
  return isLoopbackTestMode() || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
}

/**
 * Shared SSRF / Egress Network Guard used across Direct HTTP execution,
 * Server-Side Canary verification, Blueprint proposal validation, and Playwright learning.
 */
function parseIpv6Hextets(raw: string): number[] | null {
  const noZone = raw.split("%")[0]!.toLowerCase();
  // Expand trailing embedded IPv4 (e.g. ::ffff:169.254.169.254 or ::169.254.169.254)
  let normalized = noZone;
  const lastColon = noZone.lastIndexOf(":");
  const tail = lastColon >= 0 ? noZone.slice(lastColon + 1) : "";
  if (tail.includes(".")) {
    if (!net.isIPv4(tail)) return null;
    const octs = tail.split(".").map(Number);
    const hi = ((octs[0]! << 8) | octs[1]!).toString(16);
    const lo = ((octs[2]! << 8) | octs[3]!).toString(16);
    normalized = `${noZone.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = normalized.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && left.length + right.length >= 8) return null;
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  const full = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (full.length !== 8) return null;
  const out: number[] = [];
  for (const part of full) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    out.push(parseInt(part, 16));
  }
  return out;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const stripped = ip.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const ipv4Candidate = stripped.replace(/^::ffff:/, "");
  if (net.isIPv4(ipv4Candidate)) {
    const [a, b, c, d] = ipv4Candidate.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // Cloud metadata & link-local
    if (a === 168 && b === 63 && c === 129 && d === 16) return true; // Azure WireServer metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF Protocol Assignments & TEST-NET-1
    if (a === 192 && b === 88 && c === 99) return true; // 6to4 Relay Anycast
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking 198.18.0.0/15
    if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (net.isIPv6(stripped.split("%")[0]!)) {
    const h = parseIpv6Hextets(stripped);
    if (!h) return true;
    const [h0, h1, h2, h3, h4, h5, h6, h7] = h as [
      number,
      number,
      number,
      number,
      number,
      number,
      number,
      number,
    ];
    const v4 = `${(h6 >> 8) & 0xff}.${h6 & 0xff}.${(h7 >> 8) & 0xff}.${h7 & 0xff}`;
    // Handle IPv4-mapped (::ffff:a.b.c.d) & IPv4-compatible (::a.b.c.d) explicitly
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && (h5 === 0xffff || h5 === 0)) {
      // :: and ::1 are always reserved; ::a.b.c.d and ::ffff:a.b.c.d must never reach private/metadata IPv4
      if (h5 === 0) return true; // Block deprecated IPv4-compatible ::/96 entirely (incl. ::a9fe:a9fe, ::1, ::)
      return isPrivateOrReservedIp(v4);
    }
    // On a network without IPv4 (DNS64 and NAT64), a site that has only an IPv4 address is answered with 64:ff9b::/96 and
    // that address at its end (RFC 6052). The network connects to that IPv4, so that is the address to judge. Not
    // 64:ff9b:1::/48: each network decides itself where the IPv4 stands in there (RFC 8215).
    if (h0 === 0x64 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) return isPrivateOrReservedIp(v4);
    // Fail-closed: allow ONLY true Global Unicast 2000::/3 minus reserved/transition/doc prefixes
    if ((h0 & 0xe000) !== 0x2000) return true; // Blocks fc00::/7, fe80::/10, ff00::/8, 64:ff9b:1::/48, 100::/64, etc.
    if (h0 === 0x2001 && h1 === 0x0000) return true; // Teredo 2001::/32
    if (h0 === 0x2001 && h1 === 0x0002 && h2 === 0x0000) return true; // Benchmarking
    if (h0 === 0x2001 && (h1 & 0xfff0) === 0x0010) return true; // ORCHID
    if (h0 === 0x2001 && h1 === 0x0db8) return true; // Documentation 2001:db8::/32
    if (h0 === 0x2002) return true; // 6to4 (embeds arbitrary IPv4)
    if (h0 === 0x3fff && (h1 & 0xf000) === 0x0000) return true; // Documentation RFC 9637
    return false;
  }
  return true;
}

export function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "127.0.0.1" ||
    h === "::1" ||
    h === "::ffff:127.0.0.1"
  );
}

function isAlwaysBlockedHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  return (
    h === "metadata.google.internal" ||
    h === "metadata.goog" ||
    h === "169.254.169.254" ||
    h === "169.254.170.2" ||
    h === "fd00:ec2::254" ||
    h.endsWith(".internal") ||
    h.endsWith(".local") ||
    h.endsWith(".arpa")
  );
}

/**
 * Detects any userinfo prefix (`@` inside the URL authority), including empty userinfo
 * such as `https://@example.com` or `https://:@example.com` that WHATWG URL parsers strip.
 */
export const RAW_URL_USERINFO_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*@/i;

export function hasRawUrlUserinfo(rawUrl: string): boolean {
  return RAW_URL_USERINFO_RE.test(rawUrl.trim());
}

export function assertSafePublicUrlSync(
  rawUrl: string,
  opts?: { allowLocalhost?: boolean },
): URL {
  // Replace template placeholders like {{query}} before URL parsing
  const sanitized = rawUrl.replace(/\{\{[^}]+\}\}/g, "placeholder");
  if (hasRawUrlUserinfo(sanitized)) {
    throw new Error("SSRF_BLOCKED: embedded credentials in URL are not allowed");
  }
  const urlObj = new URL(sanitized);
  if (urlObj.protocol !== "https:" && urlObj.protocol !== "http:") {
    throw new Error(`Blocked unsafe URL protocol: ${urlObj.protocol}`);
  }
  if (urlObj.username || urlObj.password) {
    throw new Error("SSRF_BLOCKED: embedded credentials in URL are not allowed");
  }
  const host = urlObj.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const allowLocal =
    opts?.allowLocalhost ?? isLoopbackTestMode();

  // ALWAYS block cloud metadata and internal/link-local hostnames, even when allowLocalhost=true
  if (isAlwaysBlockedHost(host)) {
    throw new Error(`Blocked cloud metadata/internal hostname: ${host}`);
  }

  // allowLocalhost ONLY permits loopback (localhost, 127.0.0.1, ::1)
  if (isLoopbackHost(host)) {
    if (!allowLocal) {
      throw new Error(`Blocked private/loopback hostname: ${host}`);
    }
    return urlObj;
  }

  // Non-loopback private/reserved IPs (including 169.254.169.254, 10.x, 192.168.x, fd00::) are ALWAYS blocked
  if (net.isIP(host) && isPrivateOrReservedIp(host)) {
    throw new Error(`Blocked private/reserved IP address: ${host}`);
  }

  return urlObj;
}

/**
 * External pages are only read over TLS, so a plain `http://` address on the default port is moved
 * to `https://`. One on a custom port has no TLS address to try and is left to `assertTlsOrLoopback`.
 */
export function requireTlsForPublicUrl(rawUrl: string): string {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return rawUrl;
  }
  if (url.protocol !== "http:" || url.port || isLoopbackHost(url.hostname)) return rawUrl;
  url.protocol = "https:";
  return url.toString();
}

/** Refuses to connect over plain `http://` to anything but this machine. */
export function assertTlsOrLoopback(target: VerifiedPublicUrl): void {
  if (target.url.protocol !== "http:") return;
  if (target.resolvedIps.every((ip) => isLoopbackHost(ip.address) || ip.address.startsWith("127."))) return;
  throw new Error(
    `INSECURE_HTTP_BLOCKED: ${target.url.origin} uses plain http. Only https:// pages are supported.`,
  );
}

export interface VerifiedPublicUrl {
  url: URL;
  resolvedIps: Array<{ address: string; family: 4 | 6 }>;
}

function makeAbortError(signal: AbortSignal): Error {
  const r = signal.reason;
  if (r instanceof Error) return r;
  const err = new Error(typeof r === "string" && r ? r : "Request aborted");
  err.name = "AbortError";
  return err;
}

async function lookupWithAbort(
  host: string,
  signal?: AbortSignal,
): Promise<Array<{ address: string; family: number }>> {
  if (signal?.aborted) {
    throw makeAbortError(signal);
  }
  if (!signal) {
    return dns.lookup(host, { all: true }).catch(() => []);
  }
  let onAbort: (() => void) | null = null;
  const abortPromise = new Promise<never>((_, reject) => {
    onAbort = () => reject(makeAbortError(signal));
    signal.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([
      dns.lookup(host, { all: true }).catch(() => []),
      abortPromise,
    ]);
  } finally {
    if (onAbort) {
      signal.removeEventListener("abort", onAbort);
    }
  }
}

export async function assertSafePublicUrlWithIps(
  rawUrl: string,
  opts?: { allowLocalhost?: boolean; signal?: AbortSignal },
): Promise<VerifiedPublicUrl> {
  if (opts?.signal?.aborted) {
    throw makeAbortError(opts.signal);
  }
  const urlObj = assertSafePublicUrlSync(rawUrl, opts);
  const host = urlObj.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const allowLocal =
    opts?.allowLocalhost ?? isLoopbackTestMode();

  if (net.isIP(host)) {
    const family = net.isIPv6(host) ? 6 : 4;
    return { url: urlObj, resolvedIps: [{ address: host, family }] };
  }

  if (allowLocal && isLoopbackHost(host)) {
    return {
      url: urlObj,
      resolvedIps: [
        { address: "127.0.0.1", family: 4 },
        { address: "::1", family: 6 },
      ],
    };
  }

  const addrs = await lookupWithAbort(host, opts?.signal);
  if (opts?.signal?.aborted) {
    throw makeAbortError(opts.signal);
  }
  if (addrs.length === 0) {
    throw new Error(`Could not resolve hostname: ${host}`);
  }
  const verified: Array<{ address: string; family: 4 | 6 }> = [];
  for (const addr of addrs) {
    if (isPrivateOrReservedIp(addr.address)) {
      if (allowLocal && isLoopbackHost(addr.address)) {
        verified.push({
          address: addr.address,
          family: addr.family === 6 ? 6 : 4,
        });
        continue;
      }
      throw new Error(
        `Blocked hostname "${host}" resolving to private/reserved IP ${addr.address}`,
      );
    }
    verified.push({
      address: addr.address,
      family: addr.family === 6 ? 6 : 4,
    });
  }
  return { url: urlObj, resolvedIps: verified };
}

export async function assertSafePublicUrl(
  rawUrl: string,
  opts?: { allowLocalhost?: boolean; signal?: AbortSignal },
): Promise<URL> {
  const { url } = await assertSafePublicUrlWithIps(rawUrl, opts);
  return url;
}

const closedBeforeAnswer = new WeakSet<Error>();
/** A site closes a connection that was idle for some seconds. A request that was on its way just then has reached nobody. */
export function noteClosed(req: http.ClientRequest, err: NodeJS.ErrnoException, hasAnswer: boolean): Error {
  if (req.reusedSocket && !hasAnswer && /^(?:ECONNRESET|EPIPE|ECONNABORTED)$/.test(err.code ?? "")) closedBeforeAnswer.add(err);
  return err;
}
/** Reading is asked once more then, on a connection of its own. What may change something is not, for nobody knows whether it has arrived. */
export async function onceMoreWhenClosed<T>(method: string, go: (isFresh: boolean) => Promise<T>): Promise<T> {
  try {
    return await go(false);
  } catch (err) {
    if (!(err instanceof Error) || !closedBeforeAnswer.has(err) || !/^(?:GET|HEAD)$/i.test(method)) throw err;
    return go(true);
  }
}

/**
 * Connects to the addresses that were checked, whatever the name resolves to by now.
 *
 * Kept apart from the request on purpose: an open connection holds on to this function, and everything that a
 * function made inside the request can see, such as the answer, would stay in memory with it.
 */
export function pinnedLookup(
  checked: ReadonlyArray<{ address: string; family: number }>,
): NonNullable<http.RequestOptions["lookup"]> {
  const addresses = checked.map(({ address, family }) => ({ address, family }));
  return (_hostname, options, callback) => {
    // Never in the same tick: when no address can be reached, the error would come before anybody listens for it.
    if (typeof options === "object" && options?.all) process.nextTick(callback as unknown as (err: null, all: typeof addresses) => void, null, addresses);
    else process.nextTick(callback as (err: null, address: string, family: number) => void, null, addresses[0]!.address, addresses[0]!.family);
  };
}
