#!/usr/bin/env node
/**
 * Makes vendor/domutils-4.1.2.tgz: domutils 4.1.2 from npm, plus six names that version 3 had and that
 * cheerio 1 and css-select 5 still use. Version 3 has known faults with very deep pages, and there is no
 * cheerio yet that works with version 4. Remove this file, vendor/ and the two "domutils" lines in
 * package.json as soon as there is one.
 *
 * Usage: node scripts/vendor-domutils.mjs   (then `npm install`)
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const VERSION = "4.1.2";
const INTEGRITY = "sha512-oSgrKh9KaGyxAsJSThQksmgAExC1H+pns6jiR63KYshmOIO96L5mt77RwcjsVT9SyRH/AyjLOVqORK49HQ+XAg==";
const ADDED = `
// Added by webrail: names of domutils 3 that cheerio 1 and css-select 5 use.
export { hasChildren, isCDATA, isComment, isDocument, isTag, isText } from "domhandler";
`;

const out = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "vendor");
const work = fs.mkdtempSync(path.join(os.tmpdir(), "webrail-vendor-"));
try {
  const run = (cmd, args, cwd = work) => execFileSync(cmd, args, { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "inherit"] });
  run("npm", ["pack", `domutils@${VERSION}`, "--silent"]);
  const file = path.join(work, `domutils-${VERSION}.tgz`);
  const found = `sha512-${crypto.createHash("sha512").update(fs.readFileSync(file)).digest("base64")}`;
  if (found !== INTEGRITY) throw new Error(`domutils ${VERSION} from npm is not the file that was checked: ${found}`);
  run("tar", ["-xzf", file]);
  fs.rmSync(file);
  const pkg = path.join(work, "package");
  for (const entry of ["dist/index.js", "dist/index.d.ts"]) fs.appendFileSync(path.join(pkg, entry), ADDED);
  run("npm", ["pack", "--ignore-scripts", "--silent", "--pack-destination", work], pkg);
  fs.mkdirSync(out, { recursive: true });
  fs.copyFileSync(file, path.join(out, `domutils-${VERSION}.tgz`));
  console.log(`vendor/domutils-${VERSION}.tgz written`);
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
