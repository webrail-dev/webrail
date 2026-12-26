import { createInterface } from "node:readline/promises";
import { agreeToSite, isOwnChromeOn, ownChromeAnswer, setOwnChrome, sitesAgreedTo } from "../engine/own-chrome.js";
import { CHROME_HELP } from "./help.js";

const ABOUT = `webrail can read sites that block it in a new tab of the Chrome you use every day, and closes the tab again.

  - It reads the page signed in as you, so what it reads can hold your name or your orders. The agent that asked gets it.
  - It only reads and never presses anything.
  - One page at a time, 60 an hour at most, and only sites that asked whether a person is there.
  - It uses the window in front. The pages show up in the history of Chrome, and Chrome may list them as saved files.
    Do not type in Chrome while a tab opens.
  - macOS asks once whether your terminal or agent app may control Google Chrome. That is for the whole app; you can
    change it under System Settings, Privacy & Security, Automation.
`;

export async function runChromeCommand(args: string[]): Promise<void> {
  const wantJson = args.includes("--json");
  const [sub = "status", ...more] = args.filter((arg) => arg !== "--json");
  const site = sub === "on" ? more.shift() : undefined;
  if (sub === "help" || args.includes("--help") || args.includes("-h")) return void console.log(CHROME_HELP);
  if (more.length > 0 || !["on", "off", "status"].includes(sub)) throw new Error(`INVALID_PARAM: Unknown: ${[sub, ...more].join(" ")}. Use on, off or status.`);
  if (process.platform !== "darwin" && sub === "on") throw new Error("NOT_SUPPORTED: Reading in your own Chrome works on a Mac only.");
  if (sub === "off") setOwnChrome(false);
  if (sub === "on" && (site || !isOwnChromeOn())) {
    // An agent can type a command as well. This one is for the person whose sign-ins are in there.
    if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error("CONFIRMATION_REQUIRED: Only a person can turn this on. Run `webrail chrome on` in a terminal yourself.");
    console.log(ABOUT);
    const prompt = createInterface({ input: process.stdin, output: process.stdout });
    const question = site ? `Let webrail read pages of ${site} in your own Chrome, also when the site only says no? [y/N] ` : "Let webrail read pages in your own Chrome? [y/N] ";
    const said = await prompt.question(question).finally(() => prompt.close());
    if (!/^y(?:es)?$/i.test(said.trim())) return void console.log("Nothing was changed.");
    if (site) agreeToSite(site);
    else setOwnChrome(true);
  }
  const answer = ownChromeAnswer();
  const sites = sitesAgreedTo();
  if (wantJson) return void console.log(JSON.stringify({ ok: true, ownChrome: answer ?? "asks first", sites }));
  console.log(
    answer === undefined ? "On, and it asks you before the first page. Turn it off: webrail chrome off"
    : answer ? `On: sites that block webrail can be read in your own Chrome${sites.length > 0 ? `, and always ${sites.join(", ")}` : ""}. Turn it off: webrail chrome off`
    : "Off. webrail does not use your Chrome. Some features may be limited because some sites can only be read there. Turn it on: webrail chrome on",
  );
}
