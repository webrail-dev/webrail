import { WEBRAIL } from "../config/own-command.js";
import { signInNow, type SignInNow } from "../box/sign-in-again.js";
import { SessionManager } from "../engine/session-manager.js";

/**
 * Who is signed out has nothing to lend, and a script can have sent something by the time it comes to the site. So the site
 * is asked before it starts. A request tells in a moment. Where only a browser can tell, it is opened when the check in the
 * background would do that as well, for the computer may have slept until now.
 */
export async function signInBefore(host: string): Promise<SignInNow> {
  try {
    const sessions = new SessionManager();
    const domain = sessions.resolveSessionDomain(host);
    const now = domain ? sessions.getStatus(domain) : null;
    if (!now) return { is: "other" };
    const lookedAt = Math.max(0, ...[now.lastKeepaliveAt, now.lastVerifiedAt].map((at) => Date.parse(at ?? "") || 0));
    const isKnown = now.status === "active" && Date.now() - lookedAt < sessions.keepaliveIntervalFor(now);
    return now.config.keepaliveVia === "browser" && isKnown ? { is: "other" } : await signInNow({ domain: host });
  } catch {
    return { is: "other" };
  }
}

export const inUseAt = (site: string): string => `Your sign-in to ${new URL(site).hostname} is open in another webrail window or script. Close it, or wait until it ends, and start this script again.`;

export const signedOutOf = (host: string, { say }: Extract<SignInNow, { is: "ended" }>): string => {
  const why = say.replace(/^[A-Z][A-Z_]+: /, "").trim();
  return `${host} has signed you out, and webrail could not sign in again by itself.${why ? ` ${why}` : ""}${why.includes(`${WEBRAIL} `) ? "" : ` Sign in once with: ${WEBRAIL} login https://${host}`}`;
};
