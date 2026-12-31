import { doJob } from "./jobs.js";

/** `node first-job-main.js <file>`: does one job, also when the agent that asked for it is gone. */
await doJob(process.argv[2]!);
process.exit(0);
