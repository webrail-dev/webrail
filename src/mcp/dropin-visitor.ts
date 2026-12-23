import type { BrowserContext } from "playwright";
import { HttpCookieJar } from "../engine/cookie-jar.js";
import type { TransientCookie } from "../engine/http-client.js";
import type { HopCookieJar } from "../engine/public-fetch.js";
import { SessionManager } from "../engine/session-manager.js";
import { readWebStorage } from "../engine/session-storage.js";

type SavedSession = { domain: string; revision: number; cookieKeys: string[]; fingerprint: string };

/**
 * One visitor across direct-HTTP reads and the browser. Cookies set while reading over HTTP go with
 * the visitor into the browser. With a session profile, saved sign-ins are loaded per site, and
 * rotated cookies are written back.
 */
export class DropInVisitor {
  private readonly jar = new HttpCookieJar();
  private readonly saved = new Map<string, SavedSession>();
  private contexts = new WeakMap<object, Set<string>>();
  private readonly sessions: SessionManager | null;

  constructor(
    private readonly profile: string | undefined,
    sessions?: SessionManager,
  ) {
    this.sessions = profile === undefined ? null : (sessions ?? new SessionManager());
  }

  /** Domain of the saved sign-in used for the page opened last, if there is one. */
  signedInAs: string | null = null;

  reset(): void {
    this.signedInAs = null;
    this.jar.clear();
    this.saved.clear();
    this.contexts = new WeakMap();
  }

  /**
   * Loads the saved session that covers `url`. `needsBrowser` is true when the sign-in is not a
   * cookie (for example a token in localStorage), which only a browser page can use.
   */
  async open(url: string): Promise<{ needsBrowser: boolean }> {
    this.signedInAs = null;
    if (!this.sessions) return { needsBrowser: false };
    const host = new URL(url).hostname;
    let domain: string | null = null;
    try {
      domain = this.sessions.resolveSessionDomain(host, this.profile);
      if (domain && !this.saved.has(domain)) {
        const loaded = await this.sessions.injectIntoPlaywrightContext(
          { addCookies: async (cookies) => this.jar.addBrowserCookies(cookies) },
          domain,
          this.profile,
        );
        this.saved.set(domain, {
          domain,
          revision: loaded.revision,
          cookieKeys: loaded.injectedCookieKeys,
          fingerprint: "",
        });
      }
    } catch (err) {
      throw new Error(`SESSION_UNREADABLE: ${err instanceof Error ? err.message : String(err)}`);
    }
    this.signedInAs = domain;
    return { needsBrowser: domain !== null && this.jar.headerFor(url) === undefined };
  }

  /**
   * Signs in again when the site shows its login page despite the saved session, and gives the new
   * sign-in to the open browser. Returns false when a person is needed.
   */
  async signInAgain(
    context: BrowserContext,
    url: string,
    policyCheck?: (url: string, actionKind: "read" | "write") => void,
  ): Promise<boolean> {
    const domain = this.signedInAs;
    if (!this.sessions || !domain) return false;
    const res = await this.sessions.recoverSession(domain, { profile: this.profile, policyCheck });
    if (!res.ok) return false;
    this.saved.delete(domain);
    this.contexts.get(context)?.delete(domain);
    await this.open(url);
    await this.enter(context);
    return true;
  }

  /** True when a saved session applies to `domain`. */
  hasSavedSession(domain: string): boolean {
    try {
      return this.sessions?.resolveSessionDomain(domain, this.profile) != null;
    } catch {
      return false;
    }
  }

  /**
   * Cookie jar for one HTTP read. Call `save` afterwards to keep rotated session cookies.
   * `sentCookies` tells whether any hop carried one, which makes the result personal.
   */
  trackRead(): { jar: HopCookieJar; save: () => void; sentCookies: () => boolean } {
    const received: TransientCookie[] = [];
    let sent = false;
    const observedAt = Date.now();
    return {
      jar: {
        headerFor: (url) => {
          const header = this.jar.headerFor(url);
          if (header) sent = true;
          return header;
        },
        store: (raw, url) => received.push(...this.jar.store(raw, url)),
      },
      sentCookies: () => sent,
      save: () => {
        if (!this.sessions || received.length === 0) return;
        for (const session of this.saved.values()) {
          try {
            const res = this.sessions.ingestTransientCookies(session.domain, received, {
              profile: this.profile,
              observedAt,
              allowCreate: false,
            });
            if (res.revision > 0) session.revision = res.revision;
          } catch {
            // The page was read; a session that cannot be written is reported by `session status`.
          }
        }
      },
    };
  }

  /** Gives a browser context this visitor's cookies and any saved sign-in for the opened sites. */
  async enter(context: BrowserContext): Promise<void> {
    let seen = this.contexts.get(context);
    const isNew = !seen;
    if (!seen) this.contexts.set(context, (seen = new Set()));
    for (const session of this.saved.values()) {
      if (seen.has(session.domain)) continue;
      seen.add(session.domain);
      const loaded = await this.sessions!.injectIntoPlaywrightContext(context, session.domain, this.profile);
      session.revision = loaded.revision;
      session.cookieKeys = loaded.injectedCookieKeys;
    }
    if (isNew) {
      // One rejected cookie must not lose the others.
      const cookies = this.jar.toBrowserCookies();
      await context.addCookies(cookies).catch(async () => {
        for (const cookie of cookies) await context.addCookies([cookie]).catch(() => {});
      });
    }
  }

  /** Saves cookies and tokens that changed in the browser back to the saved sessions. */
  async leave(context: BrowserContext): Promise<void> {
    if (!this.sessions || this.saved.size === 0) return;
    const cookies = await context.cookies().catch(() => null);
    if (!cookies) return;
    const storage = await readWebStorage(context.pages(), () => true).catch(() => ({}));
    const fingerprint = JSON.stringify([
      cookies.map((c) => [c.name, c.domain, c.path, c.value]).sort(),
      storage,
    ]);
    for (const session of this.saved.values()) {
      if (session.fingerprint === fingerprint) continue;
      try {
        const res = await this.sessions.captureFromPlaywrightContext(context, session.domain, {
          profile: this.profile,
          reconcileDeletions: true,
          baselineCookieKeys: session.cookieKeys,
          expectedRevision: session.revision,
        });
        session.revision = res.metadata.revision ?? session.revision;
        session.fingerprint = fingerprint;
      } catch {
        // Another process holds newer cookies, so keep those.
      }
    }
  }
}
