import fs from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * Starts the tools of webrail for a coding agent. Everybody on a computer can read the commands that run on it, and the agent
 * passes on what it is told there. So what the tools need to know, keys among it, lies in a file that only this person can read.
 */
Object.assign(process.env, JSON.parse(fs.readFileSync(process.argv[2]!, "utf8")) as Record<string, string>);
const cli = fileURLToPath(new URL("../cli.js", import.meta.url));
process.argv = [process.argv[0]!, cli, "mcp"];
await import(new URL("../cli.js", import.meta.url).href);
