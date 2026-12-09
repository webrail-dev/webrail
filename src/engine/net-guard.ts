import dns from "node:dns/promises";
import net from "node:net";

/**
 * Shared SSRF / Egress Network Guard used across Direct HTTP execution,
 * Server-Side Canary verification, Blueprint proposal validation, and Playwright learning.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = ip.toLowerCase().replace(/^::ffff:/, "");
  if (net.isIPv4(cleaned)) {
    const [a, b] = cleaned.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // Cloud metadata & link-local
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (net.isIPv6(cleaned)) {
    if (cleaned === "::1" || cleaned === "::") return true;
    if (/^(fc|fd|fe8|fe9|fea|feb)/i.test(cleaned)) return true; // ULA / link-local
    return false;
  }
  return true;
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "127.0.0.1" ||
    h === "::1" ||
    h === "::ffff:127.0.0.1"
  );
}

function isAlwaysBlockedHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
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

export function assertSafePublicUrlSync(
  rawUrl: string,
  opts?: { allowLocalhost?: boolean },
): URL {
  // Replace template placeholders like {{query}} before URL parsing
  const sanitized = rawUrl.replace(/\{\{[^}]+\}\}/g, "placeholder");
  const urlObj = new URL(sanitized);
  if (urlObj.protocol !== "https:" && urlObj.protocol !== "http:") {
    throw new Error(`Blocked unsafe URL protocol: ${urlObj.protocol}`);
  }
  const host = urlObj.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const allowLocal =
    opts?.allowLocalhost ?? (process.env.VITEST === "true");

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

export async function assertSafePublicUrl(
  rawUrl: string,
  opts?: { allowLocalhost?: boolean },
): Promise<URL> {
  const urlObj = assertSafePublicUrlSync(rawUrl, opts);
  const host = urlObj.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const allowLocal =
    opts?.allowLocalhost ?? (process.env.VITEST === "true");

  if (allowLocal && isLoopbackHost(host)) {
    return urlObj;
  }
  if (net.isIP(host)) {
    return urlObj;
  }

  const addrs = await dns.lookup(host, { all: true }).catch(() => []);
  if (addrs.length === 0) {
    throw new Error(`Could not resolve hostname: ${host}`);
  }
  for (const addr of addrs) {
    if (isPrivateOrReservedIp(addr.address)) {
      if (allowLocal && isLoopbackHost(addr.address)) continue;
      throw new Error(
        `Blocked hostname "${host}" resolving to private/reserved IP ${addr.address}`,
      );
    }
  }
  return urlObj;
}
