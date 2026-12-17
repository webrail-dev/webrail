# webrail Integration Examples

Drop-in TypeScript examples showing how to connect `webrail` to existing browser scripts and AI agent frameworks in ~10 lines of code:

| Example | Use Case | File |
|---|---|---|
| **Playwright 1-line wrapper (full)** | Accelerate an existing Playwright `page` with unseen-site discovery & fallback (`accelerate(page)`) | [playwright-accelerate.ts](./playwright-accelerate.ts) |
| **Playwright drop-in quickstart** | Minimal 1-line Playwright `accelerate(page)` snippet across commerce & GitHub | [playwright-dropin.ts](./playwright-dropin.ts) |
| **Multi-step shopping workflow** | 3-step live store flow (`search_products` -> `get_product` -> guarded `add_to_cart`) over direct HTTPS | [multi-step-shopping.ts](./multi-step-shopping.ts) |
| **Vercel AI SDK** | Plug `commerce.search` and `jobs.search` directly into `generateText` / `streamText` | [vercel-ai-sdk.ts](./vercel-ai-sdk.ts) |
| **OpenAI Agents SDK** | Connect via native MCP (`npx -y webrail mcp`) or direct TypeScript tool handlers | [openai-agents-sdk.ts](./openai-agents-sdk.ts) |
| **LangGraph / LangChain** | Deterministic tool node with adaptive straggler cutoff & offline VCR replay | [langgraph-agent.ts](./langgraph-agent.ts) |

## Prerequisites for Direct SDK Scripts

Direct SDK scripts (`createWebRail()` / `accelerate(page)`) read existing local configuration (`~/.webrail/config.json` from `npx -y webrail init`, or `WEBRAIL_API_KEY` + `WEBRAIL_REGISTRY_URL`). Automatic read-only key provisioning is invoked by CLI and MCP commands, not direct SDK scripts. The 4 starter blueprints in `starter-blueprints/` work without remote config.

## Quick Live Smoke Run

```bash
npx -y webrail init # one-time setup for hosted catalog actions outside starter-blueprints/
npx tsx examples/langgraph-agent.ts
```

## Offline CI / Eval Replay (0 Network, Deterministic Local Replay)

Set `WEBRAIL_OFFLINE=1` alongside `WEBRAIL_MODE=replay` to enforce zero outbound network calls during local replay. Offline replay requires both local blueprints (bundled in `starter-blueprints/`, synced locally, or pinned via `webrail promote --with-ci`) and pre-recorded VCR fixtures: run once online with `WEBRAIL_MODE=record` first so fixtures are saved on disk (missing fixtures fail cleanly with `VCR_FIXTURE_MISSING`):

```bash
WEBRAIL_MODE=record npx tsx examples/langgraph-agent.ts
WEBRAIL_OFFLINE=1 WEBRAIL_MODE=replay npx tsx examples/langgraph-agent.ts
```
