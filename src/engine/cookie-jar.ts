import type { BrowserContext } from "playwright";
import {
  applyCookieMutations,
  parseTransientCookies,
  selectTransientCookieHeader,
  type TransientCookie,
} from "./http-client.js";

type BrowserCookie = Parameters<BrowserContext["addCookies"]>[0][number];

/** In-memory cookie jar that follows one visitor across direct-HTTP reads and into a browser. */
export class HttpCookieJar {
  private cookies: TransientCookie[] = [];

  get size(): number {
    return this.cookies.length;
  }

  list(): TransientCookie[] {
    return this.cookies.map((c) => ({ ...c }));
  }

  clear(): void {
    this.cookies = [];
  }

  add(cookies: TransientCookie[]): void {
    this.cookies = applyCookieMutations(this.cookies, cookies);
  }

  headerFor(url: string): string | undefined {
    return selectTransientCookieHeader(this.cookies, url);
  }

  /** Stores the `Set-Cookie` values of a response from `url` and returns the parsed cookies. */
  store(setCookie: string[], url: string): TransientCookie[] {
    if (setCookie.length === 0) return [];
    const headers = new Headers();
    for (const raw of setCookie) headers.append("set-cookie", raw);
    const parsed = parseTransientCookies(headers, url);
    this.add(parsed);
    return parsed;
  }

  addBrowserCookies(cookies: readonly BrowserCookie[]): void {
    this.add(
      cookies.flatMap((c) => {
        const raw = c.domain ?? "";
        const host = raw.replace(/^\.+/, "").toLowerCase();
        if (!host) return [];
        return [
          {
            name: c.name,
            value: c.value,
            host,
            ...(raw.startsWith(".") ? { domain: host } : {}),
            path: c.path ?? "/",
            secure: Boolean(c.secure),
            ...(c.httpOnly ? { httpOnly: true } : {}),
            ...(c.sameSite ? { sameSite: c.sameSite } : {}),
            ...(typeof c.expires === "number" && c.expires >= 0 ? { expires: c.expires } : {}),
          } as TransientCookie,
        ];
      }),
    );
  }

  toBrowserCookies(): BrowserCookie[] {
    return this.cookies.map((c) => ({
      name: c.name,
      value: c.value,
      domain: c.domain ? `.${c.domain}` : c.host,
      path: c.path || "/",
      expires: c.expires ?? -1,
      httpOnly: Boolean(c.httpOnly),
      secure: Boolean(c.secure),
      // Chrome rejects SameSite=None without Secure, so such a cookie falls back to its default.
      sameSite: c.sameSite === "None" && !c.secure ? "Lax" : (c.sameSite ?? "Lax"),
    }));
  }
}
