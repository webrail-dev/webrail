# webrail

**Your AI agents finish web tasks in 0.3 seconds, not 15.**

`webrail` turns repeated website actions (reads, multi-site comparisons, and verified `POST` writes) into zero-eval declarative JSON blueprints that execute over direct HTTP (~300ms, 0 browser RAM, 0 LLM browsing tokens) and fall back cleanly to Playwright whenever a site needs a browser.

Website: https://webrail.dev · Hosted API & Remote MCP: https://api.webrail.dev

## Quick Start (30 seconds)

```bash
# 1. Provision a free API key (5,000 monthly credits, stored 0600 in ~/.webrail/config.json)
npx webrail init

# 2. Discover 1,070 live websites (3,363 compiled multi-layer read & write actions)
npx webrail discover

# 3. Run direct 0-browser HTTP actions (~200-400ms)
npx webrail run github.com trending_repositories --limit 5
npx webrail run ridge.com search_products --query "wallet" --limit 3
npx webrail run anthropic.com list_jobs --limit 5

# 4. Compile any new website (JSON/GraphQL, pure SSR HTML, or multi-step HTTP chains)
npx webrail compile https://modrinth.com/mods search_mods --actionKind read
```

## MCP Server (Claude Code, Codex, Cursor, Claude Desktop, Windsurf)

Connect `webrail` with 5 slim tools (about 2,300 schema tokens):

- `webrail_discover`: List compiled direct-HTTP actions across 1,070 sites (3,363 live-verified multi-layer actions; compact directory when unfiltered, full input schemas per domain)
- `webrail_run`: Run a compiled read or verified write (`filter`, `offset`, `sortBy`, `dryRun`, `idempotencyKey`)
- `webrail_fanout`: Query multiple stores or company job boards in parallel in one ~400ms call with relevance ranking
- `webrail_learn`: Compile a public URL locally into a reusable zero-eval declarative blueprint
- `webrail_act`: Interactive compact AX-Tree browser session (`open` -> `click`/`type`/`batch` -> `finish`) that compiles JS/logged-in workflows into 0.2s HTTP blueprints for repeat runs

```bash
# Local stdio MCP
npx -y webrail mcp

# Or connect directly to Remote Streamable HTTP MCP:
# https://api.webrail.dev/mcp  (Authorization: Bearer <your-api-key>)
```

See [docs/MCP_SETUP.md](./docs/MCP_SETUP.md) for copy-paste configs for Claude Code, Claude Desktop, Cursor, Codex, Windsurf, and remote MCP hosts.

## 1-Line Playwright Accelerator

```ts
import { accelerate } from "webrail";

const fast = accelerate(page);

// Uses compiled direct-HTTP blueprints (~300ms, 0 DOM tokens);
// unseen JSON sites auto-compile passively so run 2+ hits direct HTTP.
const result = await fast.search("ridge.com", "wallet", { limit: 5 });

// Never-Break Passthrough: falls back cleanly to your Playwright callback on any miss or block
const safe = await fast.runOrFallback("example.com", "custom_action", {}, async (p) => {
  await p.goto("https://example.com");
  return p.title();
});
```

## Logged-In Sites & Human Handoff

```bash
# Sign in once in a local browser (saved in ~/.webrail/chrome-profile, mode 0700)
npx webrail login https://app.example.com

# Or attach to an existing local Chrome over loopback CDP (closes only its own tab)
npx webrail compile https://app.example.com list_items --private --cdp http://127.0.0.1:9222

# When an agent hits a CAPTCHA or login wall, complete it once in visible Chrome and let the agent resume
npx webrail resume
```

## Security & Privacy

- **Zero-Eval Blueprints**: Blueprints are pure declarative JSON schemas. No untrusted JavaScript is ever executed.
- **Blind Local Vault**: Credentials stay AES-256-GCM encrypted on your machine (`~/.webrail/vault.enc.json`), support host-scoped bindings, and are stripped from every shared schema.
- **Write Guardrails**: Supports `--dry-run`, `--idempotency-key` deduplication, spend/write limits, and post-action verification.
- **Respects Bot Walls (No Bypass)**: Never uses CAPTCHA-solving farms or anti-bot bypasses. Verified non-bypassed boundaries include Amazon `/product-reviews` (login-gated), Best Buy `/product/*` (Akamai HTTP/2 block; search works cleanly), and Reddit search (human verification challenge).
- **Data Policy & Offline Controls**: If you run `webrail discover`/`run` or local stdio MCP without running `npx webrail init` first, `webrail` lazily provisions a free **read-only** catalog key in `~/.webrail/config.json` (mode `0600`, notice printed to `stderr`) so the 1,070-site catalog works immediately. Auto-provisioned keys **never upload learned blueprints or miss telemetry**; run `npx webrail init` to opt into private cloud sync. Opt out anytime with `WEBRAIL_NO_AUTO_INIT=1`, stay 100% offline with `WEBRAIL_OFFLINE=1` or `--offline`, and disable schema sharing with `WEBRAIL_DISABLE_SHARE=1`. Authenticated, internal, and private sites stay strictly isolated to your org.

## License

MIT — see [LICENSE](./LICENSE).
