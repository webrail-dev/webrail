import fs from "node:fs";
import path from "node:path";

/**
 * What sites write down for themselves in the browser of the person. Some keep every change there first and send it when they
 * can, also days later when they are opened the next time. So a change that was only rehearsed, or that was stopped, must not
 * stay there: it would be sent after all.
 *
 * Cookies and local storage are left alone, for sign-ins are renewed in them.
 */
const PLACES = ["IndexedDB", "File System"];
const asideOf = (profileDir: string): string => path.join(profileDir, ".webrail-before");
const placeOf = (profileDir: string, name: string): string => path.join(profileDir, "Default", name);

/** Sets a copy aside, before the browser is opened. Where the disk can, it takes no room and no time. */
export function setStoredAside(profileDir: string): void {
  const making = `${asideOf(profileDir)}-half`;
  fs.rmSync(making, { recursive: true, force: true });
  fs.mkdirSync(making, { mode: 0o700 });
  for (const name of PLACES) {
    if (fs.existsSync(placeOf(profileDir, name))) fs.cpSync(placeOf(profileDir, name), path.join(making, name), { recursive: true, mode: fs.constants.COPYFILE_FICLONE });
    else fs.writeFileSync(path.join(making, `${name}.none`), "");
  }
  fs.renameSync(making, asideOf(profileDir));
}

/** Puts back what was set aside, after the browser is closed. Also after a program that ended in the middle of it. */
export function putStoredBack(profileDir: string): void {
  const aside = asideOf(profileDir);
  if (!fs.existsSync(aside)) return;
  for (const name of PLACES) {
    const [kept, none] = [path.join(aside, name), path.join(aside, `${name}.none`)];
    if (!fs.existsSync(kept) && !fs.existsSync(none)) continue;
    fs.rmSync(placeOf(profileDir, name), { recursive: true, force: true });
    if (fs.existsSync(kept)) fs.renameSync(kept, placeOf(profileDir, name));
    else fs.rmSync(none);
  }
  fs.rmSync(aside, { recursive: true, force: true });
}

/** What the sites have written down since then stays. */
export const forgetStoredAside = (profileDir: string): void => fs.rmSync(asideOf(profileDir), { recursive: true, force: true });
