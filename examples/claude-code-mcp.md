# Connecting `webrail` MCP to Claude Code, Cursor, or Codex

`webrail` exposes **5 lean MCP tools** (`~2,200` schema tokens total, vs ~14,000 for full browser MCPs):
- `webrail_discover`: inspect or search compiled direct-HTTP actions across 1,070 sites
- `webrail_run`: execute an action (`mode: "direct" | "browser" | "healed"`, 0 LLM tokens, `dryRun` & `idempotencyKey` write guardrails)
- `webrail_fanout`: query up to 25 stores or company job boards in parallel in one call
- `webrail_learn`: compile a new live URL via Tier 1.5 browserless HTTP auto-discovery first (~350ms), escalating to Tier 2 only when needed (local stdio MCP)
- `webrail_act`: 1st-run interactive browser session (`open` -> `click`/`type`/`select` via compact `[e1]..[e80]` AX-Tree refs -> `finish` auto-compiles a 0.2s blueprint for run 2+, local stdio MCP)

## 1. One-Command Setup

```bash
npx -y webrail init
```

Or connect directly to Claude Code / Codex:

```bash
claude mcp add webrail -- npx -y webrail mcp
```

## 2. Manual MCP JSON (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "webrail": {
      "command": "npx",
      "args": ["-y", "webrail", "mcp"]
    }
  }
}
```

## 3. Remote Streamable HTTP Endpoint

Hosted endpoint (read/run/fanout/discover over direct HTTP):
- **URL**: `https://api.webrail.dev/mcp`
- **Transport**: `Streamable HTTP`
- **Authentication**: `Bearer <your-api-key>` (provision via `npx -y webrail init`)
