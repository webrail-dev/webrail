import { compileFile } from "./compile.js";
import { closeWarmBrowser } from "./saved-code.js";

/** A process of its own for one recording. The agent that made it may be gone by now. */
const file = process.argv[2];
if (file) {
  await compileFile(file);
  await closeWarmBrowser();
}
process.exit(0);
