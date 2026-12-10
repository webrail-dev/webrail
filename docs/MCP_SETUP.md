# Connect webrail MCP to Your Agent

`webrail` exposes **5 lean MCP tools** (`~2,300` schema tokens total, vs ~14,000 for full browser MCPs):
- `webrail_discover` : inspect or search available direct-HTTP actions across 1,070 sites (3,363 compiled multi-layer actions; compact directory when unfiltered, full schemas per domain)
- `webrail_run` : execute a single site action (~300ms, 10k-item local filter/ranking, `dryRun` & `idempotencyKey` write guardrails; on unseen public read sites, local MCP auto-discovers structured HTTP endpoints via Tier 1.5 on run 1 with 0 browser)
- `webrail_fanout` : query multiple stores or job boards in parallel in one tool call with adaptive straggler cutoff
- `webrail_learn` : compile a new website URL via Tier 1.5 browserless HTTP auto-discovery first (~350ms), escalating to Tier 2 Playwright or your logged-in local Chrome (`cdpUrl` / `WEBRAIL_CDP_URL`) with a compact `[e1]..[eN]` accessibility snapshot only when needed
- `webrail_act` : 1st-run headless interactive browser session for JS SPAs and logged-in multi-step clicks/forms (`open` -> `click`/`type`/`select`/`scroll` or multi-step declarative `batch` of up to 12 guarded steps in one call, compact `[e1]..[e80]` AX-Tree refs, zero eval, Zero-PCI payment handoff) that auto-compiles the recorded flow into a 0.2s blueprint on `finish` so run 2+ skips the browser completely. On CAPTCHA/human-verification walls, stops cleanly and returns `npx webrail resume <id>` so the human can verify locally in a visible Chrome window and continue seamlessly.

### Optional: Signed-In Apps & Human Verification (`webrail login` / `webrail resume` / `--cdp`)

For authenticated or internal apps, run `npx webrail login [url]` once in your local terminal to sign in via an isolated browser profile (`~/.webrail/chrome-profile`, `0700` owner-only, full Chromium sandbox, no debug port). After you close that window, `webrail_act` and `webrail_learn` reuse your session **headlessly** (zero surprise browser popups on backends or CI; wipe anytime with `npx webrail logout`). If an agent hits a CAPTCHA or login wall, run `npx webrail resume` in your terminal to complete the check visually in the same profile and let the agent continue.

Prefer attaching to an already-running Chrome? Launch Chrome with `--remote-debugging-port=9222` and set `WEBRAIL_CDP_URL=http://127.0.0.1:9222` (or `--cdp http://127.0.0.1:9222`). `webrail` only allows loopback CDP hosts, closes only its own tab without shutting down your browser, strips all session cookies/tokens from compiled schemas, blocks final payment clicks (Zero-PCI handoff), and syncs private schemas strictly to your org workspace.

### Offline & Auto-Provisioning Controls

If you connect local stdio MCP (`npx -y webrail mcp`) before running `npx -y webrail init`, the first read-catalog call (`webrail_discover`, `webrail_run`, or `webrail_fanout`) lazily provisions a free **read-only** catalog key stored at `~/.webrail/config.json` (`0600`, notice logged to `stderr`) so all 1,070 sites work out of the box. Auto-provisioned keys never upload locally learned blueprints (`webrail_learn` / `webrail_act`) or telemetry. Set `WEBRAIL_NO_AUTO_INIT=1` to disable auto-provisioning, `WEBRAIL_OFFLINE=1` (or `--offline`) for zero outbound registry traffic, or `WEBRAIL_DISABLE_SHARE=1` to disable all schema uploads.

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

## 5. Remote Streamable HTTP Connectors

`webrail` also serves a hosted stateless **Streamable HTTP** MCP endpoint at `https://api.webrail.dev/mcp` (read/run/fanout/discover over direct HTTP; for local `webrail_learn` / `webrail_act` browser sessions, use local stdio via `npx -y webrail mcp`).

In your MCP host's remote server settings:
- **Transport**: `Streamable HTTP`
- **Name**: `webrail`
- **URL**: `https://api.webrail.dev/mcp`
- **Authentication**: `Bearer` with your API key (obtain via `npx -y webrail init`)

**Recommended 1-line Custom Instruction for browser-first agents:**
Because browser-native agents default to opening web pages directly, add this line to your agent's Custom Instructions / Rules so it automatically routes supported lookups through `webrail` first:

> For product searches, prices, job boards, GitHub trending, Hacker News, or tech news, always call `webrail_fanout` or `webrail_run` first before opening browser tabs.

---

## Quick Verification Prompts

Once connected, try asking your agent:
1. `"Find engineering openings at Anthropic, Vercel, and Linear and show the top roles for each."`
2. `"Compare wallet prices on ridge.com, fellowproducts.com, and allbirds.com and sort lowest first."`
3. `"Pull today's top items from GitHub Trending, Techmeme, and BBC Tech."`
