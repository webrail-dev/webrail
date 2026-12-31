import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import path from "node:path";

/**
 * Fetches the Chromium that belongs to the Playwright of webrail, with the Node.js that runs webrail. It is for computers
 * without npx. Playwright puts it into the folder that all its programs on this computer share, and does nothing when it is there.
 */
export function installBrowser(): Promise<number> {
  const playwright = path.dirname(createRequire(import.meta.url).resolve("playwright/package.json"));
  return new Promise((done, failed) => {
    spawn(process.execPath, [path.join(playwright, "cli.js"), "install", "chromium"], { stdio: "inherit" })
      .on("error", failed)
      .on("close", (code) => done(code ?? 1));
  });
}
