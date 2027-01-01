import { createInterface } from "node:readline/promises";
import { launchPersistentProfilePage, watchInteractiveProfileClose } from "../engine/cdp-fallback.js";
import { allowSender, codesFolder, codesState, findMailbox, turnCodesOff, turnCodesOn } from "../engine/mailed-code.js";
import { CODES_HELP } from "./help.js";

/** Everything it does, before the person says yes. Nothing of it may be found out only later. */
export const ABOUT_CODES = `Some sites send a code by mail when webrail signs in to them again. With this on, webrail takes the code out of your mailbox by itself.

  - It is off until you turn it on here and sign in to your mailbox in the window that opens.
  - The mailbox is opened only while a site is asking for a code, in a hidden browser on this computer.
  - webrail then reads the list of messages and leaves aside whatever is older than the request. It opens a new message only
    when it seems to come from that site, which marks it as read.
  - The code is typed into the page of that site. That site's browser may remember it, like anything typed into a page, and by
    then it is used up. No mail and no code goes to your agent, to an AI, or to webrail's server.
    webrail saves none of it, and deletes the copies of pages that its browser keeps. What your mailbox itself stores in a
    browser, such as your sign-in, stays there until you turn this off.
  - webrail gives this sign-in to no agent. Your mailbox stays signed in on this computer, as in any browser, in
    ${"{folder}"}
  - \`webrail codes\` shows each time it was used. \`webrail codes off\` signs out here and deletes all of it.
`;

/** As many as fit on a screen. */
const SHOWN = 30;
const isYes = (said: string) => /^y(?:es)?$/i.test(said.trim());

export async function runCodesCommand(args: string[], whenFree: <T>(run: () => T | Promise<T>) => Promise<T>): Promise<void> {
  const wantJson = args.includes("--json");
  const [sub = "status", ...more] = args.filter((arg) => arg !== "--json");
  if (sub === "help" || args.includes("--help") || args.includes("-h")) return void console.log(CODES_HELP);
  if (!["on", "off", "status", "allow"].includes(sub) || more.length !== (sub === "allow" ? 2 : 0)) throw new Error(`INVALID_PARAM: Unknown: ${[sub, ...more].join(" ")}. Use on, off, or allow <site> <sender>.`);
  const isPerson = process.stdin.isTTY === true && process.stdout.isTTY === true;
  // An agent can type a command as well. These are for the person whose mailbox it is.
  if ((sub === "on" || sub === "allow") && !isPerson) throw new Error(`CONFIRMATION_REQUIRED: Only a person can do this. Run \`webrail codes ${[sub, ...more].join(" ")}\` in a terminal yourself.`);
  if (sub === "off") await whenFree(() => turnCodesOff());
  if (sub === "allow") {
    const prompt = createInterface({ input: process.stdin, output: process.stdout });
    const said = await prompt.question(`Take codes for ${more[0]} also from messages that ${more[1]} sent? [y/N] `).finally(() => prompt.close());
    if (!isYes(said)) return void console.log("Nothing was changed.");
    allowSender(more[0]!, more[1]!);
  }
  if (sub === "on" && !(await turnOn(whenFree))) return;
  const { isOn, mailbox, address, since, senders, uses } = codesState();
  if (wantJson) return void console.log(JSON.stringify({ ok: true, isOn, ...(isOn ? { mailbox, address, since, senders, uses } : {}) }, null, 2));
  if (!isOn) return void console.log("Off. webrail does not look at your mail. When a site sends a code, it asks you. Turn it on: webrail codes on");
  console.log(`On since ${since?.slice(0, 10)}: webrail takes sign-in codes from ${new URL(mailbox!).hostname} (${address}). Turn it off: webrail codes off`);
  for (const [site, from] of Object.entries(senders)) console.log(`  Codes for ${site} may also come from ${from.join(", ")}`);
  const last = uses.slice(-SHOWN);
  console.log(uses.length === 0 ? "\nIt has not opened your mailbox yet." : `\nEach time it opened your mailbox${uses.length > SHOWN ? ` (the last ${SHOWN} of ${uses.length}, all of them with --json)` : ""}:`);
  for (const use of last) console.log(`  ${new Date(use.at).toLocaleString()}  ${use.site}  ${use.result}`);
}

async function turnOn(whenFree: <T>(run: () => T | Promise<T>) => Promise<T>): Promise<boolean> {
  console.log(ABOUT_CODES.replace("{folder}", codesFolder()));
  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  let address = "";
  let place = "";
  try {
    if (!isYes(await prompt.question("Let webrail take sign-in codes from your mailbox? [y/N] "))) {
      console.log("Nothing was changed.");
      return false;
    }
    address = (await prompt.question("The mail address that gets the codes: ")).trim();
    if (!/^\S+@\S+\.\S+$/.test(address)) throw new Error(`INVALID_PARAM: "${address}" is no mail address.`);
    const said = (await prompt.question("The page where you read that mail, such as https://mail.google.com: ")).trim();
    place = /^https?:\/\//i.test(said) ? said : `https://${said}`;
    if (!URL.canParse(place) || !new URL(place).hostname.includes(".")) throw new Error(`INVALID_PARAM: "${said}" is no address of a page.`);
  } finally {
    prompt.close();
  }
  const { assertSafePublicUrl, isLocalhostAllowedByEnv } = await import("../engine/net-guard.js");
  await assertSafePublicUrl(place, { allowLocalhost: isLocalhostAllowedByEnv() });
  console.log("Sign in to your mailbox in the window. When you see your messages, close it or press Enter here.");
  const conn = await whenFree(() => launchPersistentProfilePage({ headless: false, profileDir: codesFolder(), endsItself: true }));
  const closing = watchInteractiveProfileClose(conn.context);
  let seen = place;
  const follow = (page: import("playwright").Page) => void page.on("framenavigated", (frame) => void (frame === page.mainFrame() && /^https?:/.test(frame.url()) && (seen = frame.url())));
  follow(conn.page);
  conn.context.on("page", follow);
  try {
    await Promise.race([conn.page.goto(place, { waitUntil: "domcontentloaded", timeout: 30_000 }).catch(() => {}), closing.promise]);
    await closing.promise;
  } finally {
    closing.dispose();
    await conn.release();
  }
  const mailbox = await findMailbox(place, seen);
  if (!mailbox) {
    // Somebody who had it on and only wanted to sign in again keeps what they had.
    if (!codesState().mailbox) turnCodesOff();
    throw new Error("NOT_SIGNED_IN: Nobody was signed in to the mailbox when the window closed. Run `webrail codes on` again.");
  }
  turnCodesOn(mailbox, address);
  return true;
}
