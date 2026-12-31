import fs from "node:fs";
import { lookAgain, type LookLater } from "./first-job.js";
import { noteCost } from "./jobs.js";
import { spentSoFar } from "./spending.js";

/** `node look-later-main.js <file>`: looks once whether a job stands on the site, and writes beside the file what was seen. */
const file = process.argv[2]!;
const t0 = Date.now();
const l = JSON.parse(fs.readFileSync(file, "utf8")) as LookLater;
const seen = await lookAgain(l).catch((err: Error) => ({ stands: null, because: err.message }));
fs.writeFileSync(file.replace(/\.json$/, ".result.json"), JSON.stringify(seen), { mode: 0o600 });
noteCost({ kind: "look", domain: l.domain, intent: l.intent, ok: seen.stands === true, ms: Date.now() - t0, tokens: spentSoFar() });
process.exit(0);
