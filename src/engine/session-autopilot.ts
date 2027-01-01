import { isOfflineEnv } from "../config/user-config.js";
import { isOpenFor } from "./cdp-fallback.js";
import type { KeepaliveResult, SessionManager, SessionMetadata } from "./session-manager.js";

export interface SessionAutopilotHandle {
  /** Checks every session that is due now. */
  runOnce(): Promise<KeepaliveResult[]>;
  stop(): Promise<void>;
}

const DEFAULT_POLL_MS = 30_000;
const FIRST_RUN_DELAY_MS = 2_000;
/** Pause before a site that taught nothing is opened again to learn from it. */
const VISIT_AGAIN_MS = 24 * 60 * 60 * 1000;

export function isAutopilotDisabled(): boolean {
  return /^(?:1|true|yes)$/i.test(process.env.WEBRAIL_NO_KEEPALIVE?.trim() ?? "");
}

/** Last time anyone, in this process or another, saw this session signed in or tried to. */
function lastTouched(meta: SessionMetadata): number {
  return Math.max(
    ...[meta.lastKeepaliveAt, meta.lastVerifiedAt, meta.lastReauthAt].map((t) => (t ? Date.parse(t) : 0)),
  );
}

function canSignInAlone(sessions: SessionManager, meta: SessionMetadata): boolean {
  const { config } = meta;
  return Boolean(
    (config.ssoParentDomain && config.ssoRefreshUrl) ||
      (config.reauthUrl &&
        (config.vaultRefs?.passwordRef || config.vaultRefs?.passkeyRef) &&
        !sessions.savedSignInRejected(meta)),
  );
}

/**
 * Keeps every saved session signed in for as long as the process runs. Each site is checked at the
 * pace it was found to need, and signed in again before or right after the site ends the session.
 * Processes share the saved times, so running several does not multiply the requests.
 */
export function startSessionAutopilot(opts: {
  sessions: SessionManager;
  profile?: string;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  allowLocalhost?: boolean;
  onEvent?: (result: KeepaliveResult) => void;
  pollMs?: number;
  /** When false, keeps the process alive (used by `webrail session keepalive --all --daemon`). */
  unref?: boolean;
}): SessionAutopilotHandle {
  let running = true;
  const visited = new Map<string, number>();
  let timer: NodeJS.Timeout | undefined;
  let current: Promise<KeepaliveResult[]> | null = null;

  const isDue = (meta: SessionMetadata, now: number): boolean => {
    if (opts.profile !== undefined && meta.profile !== opts.profile) return false;
    if (meta.status === "empty" || meta.status === "needs_mfa") return false;
    // A dead session is tried again only when that needs no person, and not while it is paused.
    if (meta.status === "expired") {
      if (!canSignInAlone(opts.sessions, meta)) return false;
      if (meta.cooldownUntil && Date.parse(meta.cooldownUntil) > now) return false;
    }
    return now - lastTouched(meta) >= opts.sessions.keepaliveIntervalFor(meta) * 0.95;
  };

  const check = async (): Promise<KeepaliveResult[]> => {
    if (isOfflineEnv()) return [];
    const results: KeepaliveResult[] = [];
    let list: SessionMetadata[] = [];
    try {
      list = opts.sessions.list();
    } catch {
      return results;
    }
    for (const meta of list) {
      if (!running) break;
      if (meta.config.ssoOnly || !isDue(meta, Date.now()) || isOpenFor(meta.domain, meta.profile)) continue;
      try {
        const due = (m: SessionMetadata) => isDue({ ...m, status: meta.status }, Date.now());
        if (!opts.sessions.claimKeepalive(meta.domain, meta.profile, due)) continue;
      } catch {
        continue;
      }
      const network = {
        profile: meta.profile,
        background: true,
        ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}),
        ...(opts.allowLocalhost !== undefined ? { allowLocalhost: opts.allowLocalhost } : {}),
      };
      try {
        if (!meta.config.keepaliveUrl && !(await opts.sessions.learnKeepaliveUrl(meta.domain, network))) {
          const key = `${meta.domain}\0${meta.profile}`;
          if (Date.now() - (visited.get(key) ?? 0) < VISIT_AGAIN_MS) continue;
          visited.set(key, Date.now());
          const learned = await opts.sessions.learnByVisiting(meta.domain, network);
          if (!learned?.config.keepaliveUrl) continue;
        }
        const res = await opts.sessions.keepaliveOnce(meta.domain, network);
        results.push(res);
        opts.onEvent?.(res);
      } catch {
        // One site must not stop the others. `webrail session status` shows its state.
      }
    }
    return results;
  };

  const runOnce = (): Promise<KeepaliveResult[]> => {
    current ??= check().finally(() => {
      current = null;
    });
    return current;
  };

  const schedule = (delay: number) => {
    timer = setTimeout(() => {
      void runOnce().finally(() => {
        if (running) schedule(opts.pollMs ?? DEFAULT_POLL_MS);
      });
    }, delay);
    if (opts.unref !== false) timer.unref();
  };
  schedule(Math.min(FIRST_RUN_DELAY_MS, opts.pollMs ?? DEFAULT_POLL_MS));

  return {
    runOnce,
    async stop() {
      running = false;
      if (timer) clearTimeout(timer);
      await current?.catch(() => []);
    },
  };
}
