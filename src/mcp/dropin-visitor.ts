import type { BrowserContext } from "playwright";
import { HttpCookieJar } from "../engine/cookie-jar.js";
import type { TransientCookie } from "../engine/http-client.js";
import type { HopCookieJar } from "../engine/public-fetch.js";
import { cookieKey, SessionManager } from "../engine/session-manager.js";
import { readWebStorage } from "../engine/session-storage.js";

type SavedSession = { domain: string; born?: string; /** Up to which revision the requests without a browser have it. */ jarRevision: number; jarKeys: Set<string>; fingerprint: string };
/** Up to which revision a browser has a sign-in, and what it and the store have agreed on, by cookie. */
type Shared = { knows: number; agreed: Map<string, string> };

/**
 * One visitor across direct-HTTP reads and the browser. Cookies set while reading over HTTP go with
 * the visitor into the browser. With a session profile, saved sign-ins are loaded per site, and
 * rotated cookies are written back.
 */
export class DropInVisitor {
  private readonly jar = new HttpCookieJar();
  private readonly saved = new Map<string, SavedSession>();
  private contexts = new WeakMap<object, Map<string, Shared>>();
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
      const own = { addCookies: async (cookies: Parameters<BrowserContext["addCookies"]>[0]) => this.jar.addBrowserCookies(cookies) };
      const known = domain ? this.saved.get(domain) : undefined;
      if (domain && known) {
        // The browser beside it, or another program, may have been given a new one since.
        const now = this.sessions.getStatus(domain, this.profile);
        if (now && now.revision > known.jarRevision && !now.config.deviceBound) {
          const stored = new Set<string>();
          known.jarRevision = (await this.sessions.injectIntoPlaywrightContext(own, domain, this.profile, { isCookiesOnly: true, include: (c) => (stored.add(cookieKey(c)), (c.rev ?? 0) > known.jarRevision) })).revision;
          for (const key of [...known.jarKeys].filter((k) => !stored.has(k))) {
            const [name, host, at] = key.split("\0") as [string, string, string];
            for (const d of [host, `.${host}`]) this.jar.addBrowserCookies([{ name, value: "", domain: d, path: at, expires: 1 }] as never);
          }
          known.jarKeys = stored;
        }
      } else if (domain) {
        const loaded = await this.sessions.injectIntoPlaywrightContext(own, domain, this.profile);
        this.saved.set(domain, {
          domain,
          born: this.sessions.getStatus(domain, this.profile)?.createdAt,
          jarRevision: loaded.revision,
          jarKeys: new Set(loaded.injectedCookieKeys),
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

  /** Gives an open browser the stored sign-in once more, in the place of what the site has given to a guest. */
  async enterAsStored(context: BrowserContext): Promise<void> {
    if (this.signedInAs) this.contexts.get(context)?.delete(this.signedInAs);
    await this.enter(context);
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
   * `sentCookies` tells whether any hop carried one, which makes the result personal. `takeBack` is for an answer to a guest:
   * some sites let only browsers in, and what they give to everybody else is no newer sign-in.
   */
  trackRead(): { jar: HopCookieJar; save: () => void; takeBack: () => Promise<void>; sentCookies: () => boolean } {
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
      takeBack: async () => {
        const own = { addCookies: async (cookies: Parameters<BrowserContext["addCookies"]>[0]) => this.jar.addBrowserCookies(cookies) };
        if (received.length > 0) for (const { domain } of this.saved.values()) await this.sessions?.injectIntoPlaywrightContext(own, domain, this.profile, { isCookiesOnly: true });
      },
      save: () => {
        if (!this.sessions || received.length === 0) return;
        for (const session of this.saved.values()) {
          try {
            this.sessions.ingestTransientCookies(session.domain, received, {
              profile: this.profile,
              observedAt,
              allowCreate: false,
            });
          } catch {
            // The page was read; a session that cannot be written is reported by `session status`.
          }
        }
      },
    };
  }

  /**
   * Gives a browser context this visitor's cookies and any saved sign-in for the opened sites. It can stand open for hours
   * while others use the same sign-in, so it also gets what has been stored since: a site can end the sign-in when an old
   * cookie comes back.
   */
  async enter(context: BrowserContext): Promise<void> {
    let seen = this.contexts.get(context);
    const isNew = !seen;
    if (!seen) this.contexts.set(context, (seen = new Map()));
    for (const session of this.saved.values()) {
      const shared = seen.get(session.domain);
      if (shared) await this.bringUpToDate(context, session, shared);
      else {
        seen.set(session.domain, { knows: 0, agreed: new Map() });
        const loaded = await this.sessions!.injectIntoPlaywrightContext(context, session.domain, this.profile);
        const mine = new Set(loaded.injectedCookieKeys);
        seen.set(session.domain, { knows: loaded.revision, agreed: new Map((await context.cookies()).map((c): [string, string] => [cookieKey(c), c.value]).filter(([key]) => mine.has(key))) });
      }
    }
    if (isNew) {
      // One rejected cookie must not lose the others.
      const cookies = this.jar.toBrowserCookies();
      await context.addCookies(cookies).catch(async () => {
        for (const cookie of cookies) await context.addCookies([cookie]).catch(() => {});
      });
    }
  }

  /** Gives an open browser what somebody else was given since, and takes from it what was taken away. Whoever has signed out somewhere else is signed out here too. */
  private async bringUpToDate(context: BrowserContext, session: SavedSession, shared: Shared): Promise<void> {
    const now = this.sessions!.getStatus(session.domain, this.profile);
    // What is tied to a browser is renewed by that one alone.
    if (!now || now.createdAt !== session.born || now.revision <= shared.knows || now.config.deviceBound) return;
    const stored = new Set<string>();
    const given = new Map<string, string>();
    const { revision } = await this.sessions!.injectIntoPlaywrightContext(context, session.domain, this.profile, { isCookiesOnly: true, include: (c) => {
      const key = cookieKey(c);
      stored.add(key);
      const isGiven = (c.rev ?? 0) > shared.knows && shared.agreed.get(key) !== c.value;
      if (isGiven) given.set(key, c.value);
      return isGiven;
    } });
    for (const key of [...shared.agreed.keys()].filter((k) => !stored.has(k))) {
      const [name, domain, at] = key.split("\0") as [string, string, string];
      for (const d of [domain, `.${domain}`]) await context.clearCookies({ name, domain: d, path: at });
      shared.agreed.delete(key);
    }
    for (const [key, value] of given) shared.agreed.set(key, value);
    shared.knows = revision;
  }

  /** Saves cookies and tokens that changed in the browser back to the saved sessions, and nothing that only somebody else has changed. */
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
      const shared = this.contexts.get(context)?.get(session.domain);
      try {
        if (session.fingerprint !== fingerprint) {
          const res = await this.sessions.captureFromPlaywrightContext(context, session.domain, {
            profile: this.profile,
            reconcileDeletions: true,
            ...(shared ? { agreed: shared.agreed, expectedRevision: shared.knows } : {}),
            ...(session.born ? { sessionBorn: session.born } : {}),
          });
          // Where somebody else has stored something meanwhile, this browser does not have that yet.
          if (shared && !res.isBehind) shared.knows = res.metadata.revision;
          session.fingerprint = fingerprint;
        }
        if (shared) await this.bringUpToDate(context, session, shared);
      } catch {
        // The sign-in was ended or replaced meanwhile.
      }
    }
  }
}
