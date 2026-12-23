# webrail Integration Examples

Examples that connect `webrail` to browser scripts, AI agent frameworks and Python. They are part of the npm package: copy one from `node_modules/webrail/examples/` into your project.

| Example | Use Case | File |
|---|---|---|
| **Playwright 1-line wrapper (full)** | Accelerate an existing Playwright `page` with unseen-site discovery & fallback (`accelerate(page)`) | [playwright-accelerate.ts](./playwright-accelerate.ts) |
| **Playwright drop-in quickstart** | Minimal 1-line Playwright `accelerate(page)` snippet across commerce & GitHub | [playwright-dropin.ts](./playwright-dropin.ts) |
| **Multi-step shopping workflow** | 3-step store flow (`search_products` -> `list_collection_products` -> `add_to_cart`) over direct HTTPS, ending with a checkout link. A preview unless you pass `--add` | [multi-step-shopping.ts](./multi-step-shopping.ts) |
| **Vercel AI SDK** | Plug `commerce.search` and `jobs.search` directly into `generateText` / `streamText` | [vercel-ai-sdk.ts](./vercel-ai-sdk.ts) |
| **OpenAI Agents SDK** | Connect via native MCP (`npx -y webrail mcp`) or direct TypeScript tool handlers | [openai-agents-sdk.ts](./openai-agents-sdk.ts) |
| **LangGraph / LangChain** | Deterministic tool node with adaptive straggler cutoff & offline VCR replay | [langgraph-agent.ts](./langgraph-agent.ts) |
| **Python** | List actions, read a page and run actions, also signed in, through `npx -y webrail serve` | [python_sidecar.py](./python_sidecar.py) |

## Prerequisites for Direct SDK Scripts

Direct SDK scripts (`createWebRail()` / `accelerate(page)`) read existing local configuration (`~/.webrail/config.json` from `npx -y webrail init`, or `WEBRAIL_API_KEY` + `WEBRAIL_REGISTRY_URL`). Automatic read-only key provisioning is invoked by CLI and MCP commands, not direct SDK scripts. The 4 starter blueprints in `starter-blueprints/` work without remote config.

## Quick Live Smoke Run

```bash
npm install webrail
npx -y webrail init # one-time setup for hosted catalog actions outside starter-blueprints/
cp -R node_modules/webrail/examples .
npx tsx examples/langgraph-agent.ts
```

In a clone of the source, run `npm install && npm run build` first: the examples import the built package.

## Offline CI / Eval Replay (0 Network, Deterministic Local Replay)

Set `WEBRAIL_OFFLINE=1` alongside `WEBRAIL_MODE=replay` to enforce zero outbound network calls during local replay. Offline replay requires both local blueprints (bundled in `starter-blueprints/`, synced locally, or pinned via `webrail promote --with-ci`) and pre-recorded VCR fixtures: run once online with `WEBRAIL_MODE=record` first so fixtures are saved on disk (missing fixtures fail cleanly with `VCR_FIXTURE_MISSING`):

```bash
WEBRAIL_MODE=record npx tsx examples/langgraph-agent.ts
WEBRAIL_OFFLINE=1 WEBRAIL_MODE=replay npx tsx examples/langgraph-agent.ts
```
