import { SessionManager } from "../engine/session-manager.js";
import type { CodeRun, RunCodeOptions, SavedCode } from "./saved-code.js";

/** `back`: it had ended, and webrail has signed in again. `ended`: only the person can. `other`: it has not ended, or nobody can tell. */
export type SignInNow = { is: "back" | "other" } | { is: "ended"; say: string };

/** Something that needs the person's sign-in went wrong before anything was sent, and an ended sign-in can be the reason. */
export const mayBeSignedOut = (saved: Pick<SavedCode, "signedIn">, run: CodeRun): boolean =>
  saved.signedIn && !run.ok && !run.sent && run.usedBrowser && !/net::ERR_|ENOTFOUND|ECONNREFUSED/.test(run.error ?? "");

/**
 * Asks the site itself whether the person is still signed in, as the check in the background does, and signs in again where it can.
 * So nobody has to look at the page for it, and its words do not matter. `isSeen`: somebody has seen that it asks for a sign-in.
 */
export async function signInNow(saved: Pick<SavedCode, "domain">, opts: Pick<RunCodeOptions, "policyCheck" | "profile"> = {}, isSeen = false): Promise<SignInNow> {
  try {
    const sessions = new SessionManager();
    const domain = sessions.resolveSessionDomain(saved.domain, opts.profile);
    if (!domain) return { is: "other" };
    const how = { ...(opts.profile ? { profile: opts.profile } : {}), ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}), deadlineMs: Date.now() + 75_000 };
    const r = isSeen ? await sessions.recoverSession(domain, how) : await sessions.keepaliveOnce(domain, how);
    if (isSeen ? r.ok : "recovered" in r && r.recovered) return { is: "back" };
    const status = sessions.getStatus(domain, opts.profile)?.status;
    return isSeen || status === "expired" || status === "needs_mfa" ? { is: "ended", say: r.error ?? "" } : { is: "other" };
  } catch {
    return { is: "other" };
  }
}
