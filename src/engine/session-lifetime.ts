/** What was learned about how long a site keeps this account signed in. All values are epoch ms or ms. */
export interface SessionLifetime {
  /** When the current sign-in began. */
  signedInAt?: number;
  /** Last answer that showed the session was still signed in. */
  lastAliveAt?: number;
  /** Longest quiet time after which the site still knew the session. */
  survivedIdleMs?: number;
  /** Shortest quiet time after which the site had ended it. */
  endedIdleMs?: number;
  /** Oldest sign-in that still worked. */
  survivedAgeMs?: number;
  /** Age at which a sign-in ended although it was in use. */
  endedAgeMs?: number;
  /** How often it ended at about that age. Once can be a sign-out for another reason. */
  endedAgeSeen?: number;
}

const MINUTE = 60_000;
/** Gaps shorter than this say nothing about an idle timeout. */
const MIN_IDLE_SAMPLE_MS = 1000;

/** Records an answer that showed the session is signed in. */
export function noteAlive(life: SessionLifetime | undefined, now = Date.now()): SessionLifetime {
  const next: SessionLifetime = { ...life };
  if (life?.lastAliveAt !== undefined) {
    next.survivedIdleMs = Math.max(life.survivedIdleMs ?? 0, now - life.lastAliveAt);
  }
  if (life?.signedInAt !== undefined) {
    next.survivedAgeMs = Math.max(life.survivedAgeMs ?? 0, now - life.signedInAt);
  }
  next.lastAliveAt = now;
  // A longer stay than the recorded end means that end had another cause, such as a sign-out.
  if (next.endedIdleMs !== undefined && (next.survivedIdleMs ?? 0) >= next.endedIdleMs) delete next.endedIdleMs;
  if (next.endedAgeMs !== undefined && now - (life?.signedInAt ?? now) >= next.endedAgeMs * 1.2) {
    delete next.endedAgeMs;
    delete next.endedAgeSeen;
  }
  return next;
}

/** Records a new sign-in. What was learned about the site stays. */
export function noteSignedIn(life: SessionLifetime | undefined, now = Date.now()): SessionLifetime {
  return { ...life, signedInAt: now, lastAliveAt: now };
}

/**
 * Records that the site ended the session. A quiet time longer than any it survived before points to
 * an idle timeout; otherwise the session was in use and simply got too old.
 */
export function noteEnded(life: SessionLifetime | undefined, now = Date.now()): SessionLifetime {
  const next: SessionLifetime = { ...life };
  if (life?.lastAliveAt === undefined) return next;
  const idle = now - life.lastAliveAt;
  if (idle >= MIN_IDLE_SAMPLE_MS && idle > (life.survivedIdleMs ?? 0) * 1.1) {
    next.endedIdleMs = Math.min(life.endedIdleMs ?? Infinity, idle);
  } else if (life.signedInAt !== undefined) {
    const age = now - life.signedInAt;
    const again = life.endedAgeMs !== undefined && Math.abs(age - life.endedAgeMs) <= life.endedAgeMs * 0.2;
    next.endedAgeMs = again ? Math.min(life.endedAgeMs!, age) : age;
    next.endedAgeSeen = again ? (life.endedAgeSeen ?? 1) + 1 : 1;
  }
  // The same end must not be counted again by the next check.
  delete next.lastAliveAt;
  return next;
}

/** How often to touch the site so that it never sees an idle session. */
export function learnedIntervalMs(
  life: SessionLifetime | undefined,
  defaultMs: number,
  minMs: number,
): number {
  const ended = life?.endedIdleMs;
  if (ended === undefined) return defaultMs;
  const survived = life?.survivedIdleMs ?? 0;
  // Between a gap that worked and one that did not, stay with the one that worked.
  const safe = survived >= ended / 4 && survived < ended ? survived : ended / 3;
  return Math.max(minMs, Math.min(defaultMs, Math.floor(safe)));
}

/**
 * Time at which to sign in again although the session still works, because it is about to end.
 * `cookieExpiresAt` is the fixed expiry of the sign-in cookie, when it has one.
 */
export function renewAt(
  life: SessionLifetime | undefined,
  cookieExpiresAt: number | undefined,
): number | undefined {
  const candidates: number[] = [];
  if (life?.signedInAt !== undefined && life.endedAgeMs !== undefined && (life.endedAgeSeen ?? 0) >= 2) {
    candidates.push(life.signedInAt + Math.floor(life.endedAgeMs * 0.9));
  }
  if (cookieExpiresAt !== undefined) {
    const total = life?.signedInAt !== undefined ? cookieExpiresAt - life.signedInAt : 60 * MINUTE;
    candidates.push(cookieExpiresAt - Math.min(60 * MINUTE, Math.max(total * 0.1, 0)));
  }
  return candidates.length > 0 ? Math.min(...candidates) : undefined;
}

function duration(ms: number): string {
  const min = ms / MINUTE;
  if (min < 1) return `${Math.max(1, Math.round(ms / 1000))} s`;
  if (min < 90) return `${Math.round(min)} min`;
  const hours = min / 60;
  return hours < 48 ? `${Math.round(hours)} h` : `${Math.round(hours / 24)} days`;
}

/** Plain description of the learned limits, or null when none has been seen yet. */
export function describeLifetime(life: SessionLifetime | undefined): string | null {
  const parts: string[] = [];
  if (life?.endedIdleMs !== undefined) parts.push(`signs out after about ${duration(life.endedIdleMs)} without use`);
  if (life?.endedAgeMs !== undefined && (life.endedAgeSeen ?? 0) >= 2) parts.push(`ends a sign-in after about ${duration(life.endedAgeMs)}`);
  return parts.length > 0 ? parts.join("; ") : null;
}
