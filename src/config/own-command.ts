import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * How webrail is started on this computer. Mostly that is npx. Who has installed it without Node.js (`install.sh` of
 * webrail.dev, Homebrew) has a starter instead, which names itself in WEBRAIL_STARTER. There may be no npx on that computer,
 * so neither a person nor an agent can be told to use it.
 */
const STARTER = process.env.WEBRAIL_STARTER?.trim() || undefined;

/** Program and arguments that start webrail, for the settings of another program. The whole path: such a program may have another PATH. */
export function startedBy(args: string[], starter = STARTER): { command: string; args: string[] } {
  return starter ? { command: starter, args } : { command: "npx", args: ["-y", "webrail", ...args] };
}

const realPath = (file: string): string | null => {
  try {
    return fs.realpathSync(file);
  } catch {
    return null;
  }
};

/** What a person types for this starter: its name when their shell finds it by that, else its path. */
export function typedFor(starter: string, searched = process.env.PATH ?? "", home = os.homedir()): string {
  const name = path.basename(starter);
  const first = searched.split(path.delimiter).map((dir) => dir && realPath(path.join(dir, name))).find(Boolean);
  if (first && first === realPath(starter)) return name;
  const inHome = path.relative(home, starter);
  const shown = inHome.startsWith("..") || path.isAbsolute(inHome) ? starter : `~/${inHome}`;
  return /^[\w~/.+-]+$/.test(shown) ? shown : `'${starter.replaceAll("'", "'\\''")}'`;
}

const typed = STARTER && typedFor(STARTER);

/** For texts that tell a person or their agent what to type. The two differ only where webrail runs with npx. */
export const WEBRAIL = typed ?? "npx webrail";
export const WEBRAIL_Y = typed ?? "npx -y webrail";
export const INSTALL_BROWSER = typed ? `${typed} install-browser` : "npx -y webrail install-browser";

/** The same for a text that is written already and has only our own words in it, such as a help text. */
export const inOwnWords = (text: string): string => (typed ? text.replace(/\bnpx (?:-y )?webrail\b/g, () => typed) : text);

/** True in the program of webrail itself, in its commands and for an agent. False where a program of somebody uses webrail. */
let isItself = false;
export const startsAsWebrail = (): void => void (isItself = true);
export const isWebrailItself = (): boolean => isItself;
