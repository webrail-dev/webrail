# Connect webrail MCP to Your Agent

`webrail` exposes **4 lean MCP tools** (`~1,088` schema tokens total):
- `webrail_discover` : inspect or search available direct-HTTP actions across 1,072 sites (2,555 live-verified multi-layer actions; compact directory when unfiltered, full schemas per domain)
- `webrail_run` : execute a single site action (~300ms, 10k-item local filter/ranking, `dryRun` & `idempotencyKey` write guardrails)
- `webrail_fanout` : query multiple stores or job boards in parallel in one tool call with adaptive straggler cutoff
- `webrail_learn` : compile a new website URL into a reusable declarative blueprint

---

## 1. Claude Code (CLI)

```bash
claude mcp add webrail -- npx -y webrail mcp
```

Or in `~/.claude.json`:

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

## 2. Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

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

## 3. Cursor & Windsurf

Add to `.cursor/mcp.json` (or Windsurf MCP config):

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

## 4. OpenAI Codex CLI

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.webrail]
command = "npx"
args = ["-y", "webrail", "mcp"]
```

## 5. Remote Streamable HTTP Connectors (ChatGPT & Remote MCP Hosts)

`webrail` also serves a stateless **Streamable HTTP** MCP endpoint at `https://api.webrail.dev/mcp`.

In any remote MCP host (`Settings -> MCP Servers -> Add`):
- **Transport**: `Streamable HTTP`
- **Name**: `webrail`
- **URL**: `https://api.webrail.dev/mcp`
- **Authentication**: `Bearer` with your API key (run `npx webrail init` to get a free key)

**Recommended 1-line Custom Instruction for browser-first agents:**
Because browser-native agents default to opening web pages directly, add this line to your agent's Custom Instructions / Rules so it automatically routes supported lookups through `webrail` first:

> For product searches, prices, job boards, GitHub trending, Hacker News, or tech news, always call `webrail_fanout` or `webrail_run` first before opening browser tabs.

---

## Quick Verification Prompts

Once connected, try asking your agent:
1. `"Find engineering openings at Anthropic, Vercel, and Linear and show the top roles for each."`
2. `"Compare wallet prices on ridge.com, fellowproducts.com, and allbirds.com and sort lowest first."`
3. `"Pull today's top items from GitHub Trending, Techmeme, and BBC Tech."`
