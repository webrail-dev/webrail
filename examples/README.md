# webrail Integration Examples

Drop-in TypeScript examples showing how to connect `webrail` to existing browser scripts and AI agent frameworks in ~10 lines of code:

| Example | Use Case | File |
|---|---|---|
| **Playwright 1-line wrapper** | Accelerate an existing Playwright `page` with automatic fallback (`accelerate(page)`) | [playwright-accelerate.ts](./playwright-accelerate.ts) |
| **Vercel AI SDK** | Plug `commerce.search` and `jobs.search` directly into `generateText` / `streamText` | [vercel-ai-sdk.ts](./vercel-ai-sdk.ts) |
| **OpenAI Agents SDK** | Connect via native MCP (`npx -y webrail mcp`) or direct TypeScript tool handlers | [openai-agents-sdk.ts](./openai-agents-sdk.ts) |
| **LangGraph / LangChain** | Deterministic tool node with adaptive straggler cutoff & offline VCR replay | [langgraph-agent.ts](./langgraph-agent.ts) |

## Quick Live Smoke Run

```bash
npx tsx examples/langgraph-agent.ts
```

## Offline CI / Eval Replay (0 Network, <1ms)

```bash
WEBRAIL_MODE=record npx tsx examples/langgraph-agent.ts
WEBRAIL_MODE=replay npx tsx examples/langgraph-agent.ts
```
