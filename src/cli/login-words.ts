import { WEBRAIL } from "../config/own-command.js";

/**
 * What `webrail login` says to a person in a terminal: how to begin, how it ended, and what is left for them to do. Programs
 * get all of it as JSON.
 */
export function wordsAtTheStart(how: { savePassword: boolean; addPasskey: boolean }): string {
  return (
    `A browser window is opening. Sign in as usual, then close it.${how.savePassword ? " Your password is saved only on this computer, encrypted." : ""}` +
    (how.addPasskey ? "\nThen open the site's security settings there and press its button to add a passkey, before you close it." : "")
  );
}

/** The window is closed, and nothing would be seen for up to half a minute. Whoever reads nothing takes that for the end. */
export const WORDS_MEANWHILE = "Saving your sign-in. This can take half a minute...";

export function wordsAtTheEnd(how: {
  /** The site at which a sign-in was found. */
  site?: string;
  /** With a saved password or passkey. */
  canSignInAgain: boolean;
  /** Where the person was sent. */
  asked: string;
  /** What did not go as they had asked for. */
  open: string[];
}): string {
  const end = how.site
    ? `You're signed in to ${how.site}.${how.canSignInAgain ? " If the site logs you out, webrail signs you back in." : ""}`
    : `No sign-in was found${how.asked ? ` at ${how.asked}` : ""}. Run this again, and close the window after you are signed in: ${WEBRAIL} login ${how.asked || "<url>"}`;
  return [end, ...how.open].join("\n");
}
