import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** A file of this computer that may go into a form: one that exists, and none of the keys and settings of programs. */
export function fileToAttach(given: string): { path: string } | { error: string } {
  const full = path.resolve(given);
  let real: string;
  try {
    real = fs.realpathSync(full);
    if (!given.trim() || !fs.statSync(real).isFile()) throw new Error("no file");
  } catch {
    return { error: `There is no file at ${full}.` };
  }
  // What webrail has downloaded for the person lies in its own folder, and is there to be used.
  const own = path.join(os.homedir(), ".webrail", "downloads");
  const rest = fs.existsSync(own) && real.startsWith(fs.realpathSync(own) + path.sep) ? path.relative(fs.realpathSync(own), real) : real;
  // Keys and settings live in folders whose name begins with a dot. Nobody attaches them to a form.
  if (rest.split(path.sep).some((part) => part.startsWith("."))) return { error: `${full} is in a hidden folder and is not attached.` };
  return { path: real };
}
