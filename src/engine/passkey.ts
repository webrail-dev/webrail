import type { CDPSession, Page } from "playwright";
import { runInPage } from "./deep-dom.js";
import { isSameSiteHost } from "./public-suffix.js";

/**
 * A passkey that belongs to webrail: created on a person's request in their own account settings,
 * and kept in the encrypted vault. It works like a passkey in a password manager.
 */
export interface StoredPasskey {
  credentialId: string;
  rpId: string;
  privateKey: string;
  userHandle?: string;
  userName?: string;
  userDisplayName?: string;
  signCount: number;
}

interface CdpCredential extends StoredPasskey {
  isResidentCredential: boolean;
}

const MAX_KEYS = 8;

export function serializePasskeys(keys: StoredPasskey[]): string {
  return JSON.stringify({ v: 1, keys: keys.slice(-MAX_KEYS) });
}

export function parsePasskeys(raw: string): StoredPasskey[] {
  try {
    const parsed = JSON.parse(raw) as { v?: unknown; keys?: unknown };
    if (parsed?.v !== 1 || !Array.isArray(parsed.keys)) return [];
    return parsed.keys.filter(
      (k): k is StoredPasskey =>
        Boolean(k) &&
        typeof (k as StoredPasskey).credentialId === "string" &&
        typeof (k as StoredPasskey).rpId === "string" &&
        typeof (k as StoredPasskey).privateKey === "string",
    );
  } catch {
    return [];
  }
}

function toStored(c: CdpCredential): StoredPasskey {
  return {
    credentialId: c.credentialId,
    rpId: c.rpId,
    privateKey: c.privateKey,
    signCount: c.signCount ?? 0,
    ...(c.userHandle ? { userHandle: c.userHandle } : {}),
    ...(c.userName ? { userName: c.userName } : {}),
    ...(c.userDisplayName ? { userDisplayName: c.userDisplayName } : {}),
  };
}

export interface AttachedPasskeys {
  /** Number of sign-ins these passkeys answered on this page. */
  uses(): number;
  /** Current keys, with the counters the next sign-in must continue from. */
  current(): StoredPasskey[];
  dispose(): Promise<void>;
}

/** Runs in every frame before the site's own code: a new passkey is refused, as if the person said no. */
function refuseNewPasskeys(): void {
  const container = globalThis.CredentialsContainer?.prototype;
  if (!container) return;
  Object.defineProperty(container, "create", {
    value: () => Promise.reject(new DOMException("The operation either timed out or was not allowed.", "NotAllowedError")),
    writable: false,
    configurable: false,
  });
}

/**
 * Makes these passkeys usable on a page. The browser still checks that a passkey is used only on the
 * site it was made for. A site can create a new one only when `onCreated` is given, which means a
 * person asked for it: a passkey is lasting access to the account.
 */
export async function attachPasskeys(
  page: Page,
  keys: StoredPasskey[],
  onCreated?: (key: StoredPasskey) => void,
): Promise<AttachedPasskeys> {
  const cdp: CDPSession = await page.context().newCDPSession(page);
  const known = new Map(keys.map((k) => [k.credentialId, k] as const));
  let uses = 0;
  if (!onCreated) await page.addInitScript(refuseNewPasskeys);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  cdp.on("WebAuthn.credentialAdded", (e: { credential: unknown }) => {
    const key = toStored(e.credential as CdpCredential);
    if (known.has(key.credentialId)) return;
    if (!onCreated) {
      void cdp.send("WebAuthn.removeCredential", { authenticatorId, credentialId: key.credentialId }).catch(() => {});
      return;
    }
    known.set(key.credentialId, key);
    onCreated(key);
  });
  cdp.on("WebAuthn.credentialAsserted", (e: { credential: unknown }) => {
    const key = toStored(e.credential as CdpCredential);
    const before = known.get(key.credentialId);
    if (!before) return;
    uses++;
    known.set(key.credentialId, { ...before, ...key, privateKey: key.privateKey || before?.privateKey || "" });
  });
  for (const key of keys) {
    await cdp.send("WebAuthn.addCredential", {
      authenticatorId,
      credential: { ...key, isResidentCredential: true },
    });
  }
  return {
    uses: () => uses,
    current: () => [...known.values()],
    dispose: async () => {
      await cdp.detach().catch(() => {});
    },
  };
}

/** True when a passkey made for `rpId` may be used on `host`. */
export function passkeyCovers(rpId: string, host: string): boolean {
  return host === rpId || (host.endsWith(`.${rpId}`) && isSameSiteHost(rpId, host));
}

/** Presses the page's own passkey button, when it has one. */
export async function pressPasskeyButton(page: Page): Promise<boolean> {
  return runInPage(page, (deepAll) => {
      const re = /passkey|security key|face id|touch id|fingerprint|windows hello|biometric|\uD328\uC2A4\uD0A4|\uC9C0\uBB38|\uC0DD\uCCB4/i;
      const not = /create|add|set ?up|register|learn|what is|manage|\uB9CC\uB4E4|\uB4F1\uB85D|\uCD94\uAC00/i;
      const hit = deepAll(
        'button, a, input[type="button"], input[type="submit"], [role="button"], [role="link"]',
      ).find((el) => {
        const text = `${(el as HTMLInputElement).value ?? ""} ${el.innerText ?? ""} ${el.getAttribute("aria-label") ?? ""}`;
        return el.offsetWidth > 4 && el.offsetHeight > 4 && re.test(text) && !not.test(text) && !el.hasAttribute("data-wr-passkey");
      });
      if (!hit) return false;
      hit.setAttribute("data-wr-passkey", "1");
      hit.click();
      return true;
    }).catch(() => false);
}
