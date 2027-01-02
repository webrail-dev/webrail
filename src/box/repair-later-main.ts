import { allTold } from "./ask-ours.js";
import { repairFromFile } from "./repair-action.js";

/** `node repair-later-main.js <file>`: has an action repaired for a program that could not wait for it. */
await repairFromFile(process.argv[2]!).catch(() => {});
await allTold();
process.exit(0);
