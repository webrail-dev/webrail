# webrail

**Your AI agents finish web tasks in 0.3 seconds, not 15.**

`webrail` turns repeated website actions (reads, multi-site comparisons, and verified `POST` writes) into zero-eval declarative JSON blueprints that execute over direct HTTP (~300ms, 0 browser RAM, 0 LLM browsing tokens) and fall back cleanly to Playwright whenever a site needs a browser.

Website: https://webrail.dev · Hosted API & Remote MCP: https://api.webrail.dev

## Quick Start (30 seconds)

```bash
# 1. Provision a free API key (5,000 monthly credits, stored 0600 in ~/.webrail/config.json)
npx webrail init
# Or connect an existing / upgraded key:
# npx webrail init --key <your-api-key>

# 2. Discover 1,070 live websites (3,363 compiled multi-layer read & write actions)
npx webrail discover

# 3. Run direct 0-browser HTTP actions & real writes (~230ms median)
npx webrail run misen.com search_products --query "10 inch frying pan" --limit 3
npx webrail run status.openai.com get_status
npx webrail run github.com list_releases --owner anthropics --repo claude-code --limit 3

# 4. Open your account, savings, private schemas & guardrails dashboard (1 click, zero key paste)
npx webrail dashboard

# 5. Pin contracts & run 0-network offline CI tests (~0.7ms)
npx webrail snapshot github.com trending_repositories
npx webrail check --offline

# 6. Compile any new website (Tier 1.5 HTTP-first auto-discovery in ~300ms with 0 browser;
#    escalates headlessly to Tier 2 when needed)
npx webrail compile https://modrinth.com/mods search_mods --actionKind read
# One-time local sign-in or CAPTCHA/2FA handoff (saved locally in ~/.webrail/chrome-profile, 0700):
npx webrail login https://app.example.com
npx webrail resume                        # complete a pending human verification/login handoff
npx webrail compile https://app.example.com/dashboard list_items --private --profile
# Wipe saved local browser profile anytime:
npx webrail logout
```

## MCP Server (Claude Code, Codex, Cursor, Windsurf, ChatGPT / Remote MCP)

Connect `webrail` with 5 lean tools (~2,300 schema tokens):

- `webrail_discover`: List or search compiled direct-HTTP actions across 1,070 sites (3,363 compiled multi-layer actions; compact directory when unfiltered, full input schemas per domain)
- `webrail_run`: Run a compiled read or verified write (`filter`, `offset`, `sortBy`, `dryRun`, `idempotencyKey`); local MCP auto-discovers unseen public sites via Tier 1.5 direct HTTP on run 1 with 0 browser
- `webrail_fanout`: Query multiple stores or company job boards in parallel in one ~400ms call with BM25-lite IDF relevance ranking and diversity
- `webrail_learn`: Compile a URL locally via Tier 1.5 browserless HTTP auto-discovery first (~300ms), escalating headlessly to Tier 2 (`~/.webrail/chrome-profile`, loopback `--cdp`, or ephemeral Playwright) with a compact accessibility snapshot when needed
- `webrail_act`: 1st-run headless interactive browser session (`open` -> `click`/`type`/`select`/`scroll` or declarative `batch` of up to 12 guarded steps in one call via compact `[e1]..[e80]` AX-Tree refs, zero eval, Zero-PCI payment handoff, `webrail resume` human verification handoff) that auto-compiles the recorded flow into a 0.2s blueprint on `finish` so run 2+ skips the browser

```bash
# Local stdio MCP
npx -y webrail mcp

# Or connect directly to Remote Streamable HTTP MCP:
# https://api.webrail.dev/mcp  (Authorization: Bearer <your-api-key>)
```

See [docs/MCP_SETUP.md](https://github.com/webrail-dev/webrail/blob/main/docs/MCP_SETUP.md) for copy-paste configs for Claude Code, Claude Desktop, Cursor, Codex, Windsurf, and Remote Streamable HTTP MCP clients.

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

See runnable framework examples on GitHub ([`examples/`](https://github.com/webrail-dev/webrail/tree/main/examples)):
- [`examples/playwright-accelerate.ts`](https://github.com/webrail-dev/webrail/blob/main/examples/playwright-accelerate.ts)
- [`examples/vercel-ai-sdk.ts`](https://github.com/webrail-dev/webrail/blob/main/examples/vercel-ai-sdk.ts)
- [`examples/openai-agents-sdk.ts`](https://github.com/webrail-dev/webrail/blob/main/examples/openai-agents-sdk.ts)
- [`examples/langgraph-agent.ts`](https://github.com/webrail-dev/webrail/blob/main/examples/langgraph-agent.ts)

## Security & Privacy

- **Zero-Eval Blueprints**: Blueprints are pure declarative JSON schemas. No untrusted JavaScript is ever executed.
- **Blind Local Vault**: Credentials stay AES-256-GCM encrypted on your machine (`~/.webrail/vault.enc.json`), support host-scoped bindings, and are stripped from every shared schema.
- **Write Guardrails**: Supports `--dry-run`, `--idempotency-key` deduplication, spend/write limits, and post-action verification.
- **Respects Bot Walls (No Bypass)**: Never uses CAPTCHA-solving farms or anti-bot bypasses. Verified non-bypassed boundaries include Amazon `/product-reviews` (login-gated), Best Buy `/product/*` (Akamai HTTP/2 block; search works cleanly), and Reddit search (human verification challenge).
- **Data Policy**: Anonymous public schemas help improve webrail. Authenticated and private sites stay strictly isolated to your org.

## License

MIT — see [LICENSE](./LICENSE).
