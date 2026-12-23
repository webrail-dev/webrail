/**
 * How many repeat runs one process can hold at once.
 *
 *   webrail bench concurrency [--runs 1000] [--rounds 3]
 *
 * Each run goes through `WebRailRunner.run` (saved action, request, extraction, output check) against a
 * local server in its own process that answers after 200 ms. It measures this machine, not a live site:
 * real sites set their own rate limits.
 */
import { fork } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WebRailRunner } from "../engine/runner.js";
import { ExecutionLedger } from "../engine/write-guard.js";
import { BlueprintRegistry } from "../registry/store.js";
import { sanitizeBlueprint } from "../schema/blueprint.js";

const RESPONSE_DELAY_MS = 200;
const self = fileURLToPath(import.meta.url);

function serve(): void {
  const server = http.createServer((req, res) => {
    setTimeout(() => {
      res.setHeader("content-type", "application/json");
      const q = new URL(req.url ?? "/", "http://localhost").searchParams.get("q") ?? "";
      res.end(
        JSON.stringify({
          items: Array.from({ length: 20 }, (_, i) => ({ title: `Row ${i} for ${q}`, sku: `${q}-${i}` })),
        }),
      );
    }, RESPONSE_DELAY_MS);
  });
  server.listen(0, "127.0.0.1", () => {
    const addr = server.address();
    process.send?.(typeof addr === "object" && addr ? addr.port : 0);
  });
  process.on("disconnect", () => process.exit(0));
}

export async function measureConcurrency(runs = 1000, rounds = 3): Promise<void> {
  process.env.WEBRAIL_ALLOW_LOCALHOST = "true";
  const child = fork(self, ["--serve"], { execArgv: process.execArgv });
  const port = await new Promise<number>((resolve) => child.once("message", (p) => resolve(Number(p))));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "webrail-concurrency-"));
  try {
    const registry = new BlueprintRegistry(path.join(dir, "blueprints"));
    registry.save(
      sanitizeBlueprint({
        id: "127.0.0.1/search_rows",
        domain: "127.0.0.1",
        intent: "search_rows",
        updatedAt: new Date().toISOString(),
        inputs: { query: { type: "string", required: true, description: "Row name" } },
        tier1_http: {
          method: "GET",
          urlTemplate: `http://127.0.0.1:${port}/rows`,
          queryParams: { q: "{{query}}" },
          impersonate: "none",
          responseType: "json",
          itemsPath: "items",
          fields: { title: { path: "title", transform: "trim" } },
        },
      }),
    );
    const runner = new WebRailRunner(registry, undefined, {
      ledger: new ExecutionLedger({ persistPath: null }),
      cwd: dir,
      disableProjectOverlay: true,
      skipLocalStats: true,
    });
    const run = async (name: string): Promise<boolean> => {
      const res = await runner.run(
        "127.0.0.1",
        "search_rows",
        { query: name },
        { allowBrowserFallback: false, autoHeal: false, noCache: true, timeoutMs: 30_000, limit: 5 },
      );
      // Every run must get its own rows back, not a neighbour's.
      return res.ok && res.items.length === 5 && String(res.items[0]?.title) === `Row 0 for ${name}`;
    };
    const rssMb = () => Math.round(process.memoryUsage().rss / 1e6);

    if (!(await run("warmup"))) throw new Error("warm-up run failed");
    console.log(`${os.cpus()[0]?.model ?? "CPU"}, ${Math.round(os.totalmem() / 2 ** 30)} GB, Node ${process.version}`);
    for (let round = 1; round <= rounds; round++) {
      const before = rssMb();
      let peak = before;
      const sampler = setInterval(() => (peak = Math.max(peak, rssMb())), 10);
      const start = performance.now();
      const results = await Promise.all(Array.from({ length: runs }, (_, i) => run(`r${round}-${i}`)));
      const ms = Math.round(performance.now() - start);
      clearInterval(sampler);
      peak = Math.max(peak, rssMb());
      console.log(
        `round ${round}: ${results.filter(Boolean).length}/${runs} correct in ${ms} ms, process memory ${before} MB before, ${peak} MB peak`,
      );
    }
  } finally {
    child.disconnect();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// The test server is this same file, started as a child process.
if (process.argv[1] === self && process.argv[2] === "--serve") serve();
