# Connecting `webrail` MCP to Claude Code, Cursor, or Codex

`webrail` exposes **10 lean native MCP tools** (plus a 15-tool `@playwright/mcp` drop-in via `npx -y webrail playwright-mcp`):
- `webrail_discover`: inspect or search catalog actions across 1,070 sites
- `webrail_run`: execute an action (`mode: "direct" | "browser" | "healed"`, 0 execution AI tokens, `dryRun` & `idempotencyKey` write guardrails)
- `webrail_fanout`: query up to 50 stores or company job boards in parallel in one call
- `webrail_page_state`: read compact structured page JSON from any public URL over direct HTTPS
- `webrail_scan_site`: discover forms, feeds, and candidate actions on any public URL without launching a browser
- `webrail_learn`: compile a new live URL via automatic first-run HTTPS discovery first (~350ms), falling back to a local browser only when needed (local stdio MCP)
- `webrail_act`: first-run interactive local browser session (`open` -> `click`/`type`/`select` on interactive browser elements -> `finish` compiles a reusable 0.2s HTTPS workflow for run 2+, local stdio MCP)
- `webrail_checkout`: get the final price from stores with a checkout for agents and open the store's page, where the person pays (local stdio MCP)
- `webrail_watch`: check a saved action again and again and hear about what is different (local stdio MCP)
- `webrail_repair`: finish the repair of a saved action whose page changed (local stdio MCP)

## 1. One-Command Setup

```bash
npx -y webrail init
```

Or connect directly to Claude Code or Codex:

```bash
# Claude Code (10 native tools, or pass `playwright-mcp` for the 15-tool drop-in)
claude mcp add webrail -- npx -y webrail mcp

# OpenAI Codex CLI
codex mcp add webrail -- npx -y webrail mcp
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

Hosted endpoint (read/run/fanout/discover over direct HTTPS):
- **URL**: `https://api.webrail.dev/mcp`
- **Transport**: `Streamable HTTP`
- **Authentication**: `Bearer <your-api-key>` (provision via `npx -y webrail init`)
