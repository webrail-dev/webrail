# Connecting `webrail` MCP to Claude Code, Cursor, or Codex

`webrail` exposes 4 lean MCP tools (~1,088 tokens total context overhead):
- `webrail_discover`: list compiled actions by domain or intent
- `webrail_run`: execute a single action (`mode: "direct" | "browser"`, 0 LLM tokens)
- `webrail_fanout`: query multiple stores or job boards in parallel in one tool call
- `webrail_learn`: compile a new live URL into a zero-eval declarative blueprint

## 1. Provision Free Key & Generate Config Automatically

```bash
npx -y webrail init claude-code
```

## 2. Claude Code / Cursor MCP JSON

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

## 3. Hosted Streamable HTTP Endpoint

Remote agents can connect directly to `https://api.webrail.dev/mcp` using `Authorization: Bearer <your-api-key>`.
