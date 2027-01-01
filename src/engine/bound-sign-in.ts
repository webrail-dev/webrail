import fs from "node:fs";
import path from "node:path";
import type { BrowserContext, Page } from "playwright";

/** Longer than a request is on its way and the browser needs for a new proof. */
const TOO_CLOSE_MS = 5_000;

/** The browser writes the site of each of them into this file. Without one there is nothing to ask. */
function keepsBoundSignIns(profileDir: string): boolean {
  return ["", "Network"].some((folder) => {
    try {
      return fs.readFileSync(path.join(profileDir, "Default", folder, "Device Bound Sessions")).includes("https://");
    } catch {
      return false;
    }
  });
}

/**
 * Some sites tie a sign-in to the browser: beside the long cookie stands a short one, a proof that the browser renews with a
 * key of its own. A page that is opened in the last moment of the proof sends its first requests with it, they arrive when it
 * has ended, and a strict site takes that for a stolen sign-in and ends it. Once the proof has ended, the browser makes a new
 * one before it sends anything. So the last seconds of a proof are waited out. Which cookies are proofs the browser says itself.
 */
export async function waitOutProofs(context: BrowserContext, page: Page, profileDir: string): Promise<void> {
  if (!keepsBoundSignIns(profileDir)) return;
  const cdp = await context.newCDPSession(page).catch(() => null);
  if (!cdp) return;
  let late: NodeJS.Timeout | undefined;
  try {
    const known = new Promise<{ cookieCravings?: { name: string; domain: string; path: string }[] }[]>((resolve) => {
      // Before it has read them from the disk the browser says that there are none.
      cdp.on("Network.deviceBoundSessionsAdded", (e) => void (e.sessions.length > 0 && resolve(e.sessions)));
      late = setTimeout(() => resolve([]), 2000);
    });
    await cdp.send("Network.enable");
    await cdp.send("Network.enableDeviceBoundSessions", { enable: true });
    const bare = (domain: string) => domain.replace(/^\./, "");
    const proofs = new Set((await known).flatMap((s) => s.cookieCravings ?? []).map((c) => `${c.name}\0${bare(c.domain)}\0${c.path}`));
    if (proofs.size === 0) return;
    const left = (await context.cookies())
      .filter((c) => c.expires > 0 && proofs.has(`${c.name}\0${bare(c.domain)}\0${c.path}`))
      .map((c) => c.expires * 1000 - Date.now())
      .filter((ms) => ms > 0 && ms < TOO_CLOSE_MS);
    if (left.length > 0) await new Promise((r) => setTimeout(r, Math.max(...left) + 50));
  } catch {
    // an older browser does not know the question
  } finally {
    clearTimeout(late);
    await cdp.detach().catch(() => {});
  }
}
