import { SessionManager } from "../engine/session-manager.js";
import { wasLedToSignIn, type CodeRun, type RunCodeOptions, type SavedCode } from "./saved-code.js";

/** `back`: it had ended, and webrail has signed in again. `ended`: only the person can. `other`: it has not ended, or nobody can tell. `holds`: the site itself has said that it has not. */
export type SignInNow = { is: "back" } | { is: "other"; holds?: boolean } | { is: "ended"; say: string };

/** Something that needs the person's sign-in went wrong before anything was sent, and an ended sign-in can be the reason. */
export const mayBeSignedOut = (saved: Pick<SavedCode, "signedIn">, run: CodeRun): boolean =>
  saved.signedIn && !run.ok && !run.sent && (wasLedToSignIn(run) || run.usedBrowser) && !/net::ERR_|ENOTFOUND|ECONNREFUSED/.test(run.error ?? "");

/**
 * Asks the site itself whether the person is still signed in, as the check in the background does, and signs in again where it can.
 * So nobody has to look at the page for it, and its words do not matter. `isSeen`: somebody has seen that it asks for a sign-in.
 * `since`: when it ended for somebody, and another run may have signed in again in the meantime. `onlyLooks`: that was tried already.
 */
export async function signInNow(saved: Pick<SavedCode, "domain">, opts: Pick<RunCodeOptions, "policyCheck" | "profile"> & { since?: number; onlyLooks?: boolean } = {}, isSeen = false): Promise<SignInNow> {
  try {
    const sessions = new SessionManager();
    const domain = sessions.resolveSessionDomain(saved.domain, opts.profile);
    if (!domain) return { is: "other" };
    const how = { ...(opts.profile ? { profile: opts.profile } : {}), ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}), ...(opts.onlyLooks ? { autoRecover: false } : {}) };
    const r = isSeen ? await sessions.recoverSession(domain, how) : await sessions.keepaliveOnce(domain, how);
    if (isSeen ? r.ok : "recovered" in r && r.recovered) return { is: "back" };
    const now = sessions.getStatus(domain, opts.profile);
    if (isSeen || now?.status === "expired" || now?.status === "needs_mfa") return { is: "ended", say: r.error ?? "" };
    if (opts.since !== undefined && Date.parse(now?.lastReauthAt ?? "") > opts.since) return { is: "back" };
    return { is: "other", holds: r.ok && !("verified" in r && r.verified === false) && !("browserBusy" in r && r.browserBusy) };
  } catch {
    return { is: "other" };
  }
}
