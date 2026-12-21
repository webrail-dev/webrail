# webrail

**Cut AI web agent costs by over 90%. Down to $0 on repeat runs.**

Read pages, fill forms, and complete web actions up to 20x faster with $0 repeat cost, 0 AI tokens, and 0 MB browser memory. `webrail` uses a fast direct path by default and opens your local browser automatically whenever a page needs a login, security check, or visual review.

- Website: https://webrail.dev
- Hosted API & Remote MCP: https://api.webrail.dev
- License: MIT (Free forever on public sites, no signup required locally)

## Start in 10 seconds

Run any of these non-blocking commands right away:

```bash
# 1. Drop-in replacement for @playwright/mcp in Claude Code
claude mcp add webrail -- npx -y webrail playwright-mcp

# 2. Search a live store directly (~0.2s, 0 MB browser RAM, $0 execution AI cost)
npx -y webrail run allbirds.com search_products --query "runner" --limit 5

# 3. Read structured data from any public URL
npx -y webrail read https://en.wikipedia.org/wiki/HTTP
```

To watch an interactive local browser vs direct HTTPS form-fill race on `/demo/ap402`, launch Local Studio in its own terminal (`127.0.0.1:8788`, Ctrl+C to stop):

```bash
npx -y webrail studio
```

## How it works

1. **Run 1 learns the workflow once**: Your agent completes the task once. `webrail` records the clean path and verifies the result.
2. **Repeat runs cost $0 ($0.00 execution AI cost)**: Subsequent runs finish in 1 ms locally or 145-1,130 ms across the live benchmark tasks below (227 ms median across 3,320 timed catalog entries) with 0 AI tokens and 0 MB browser memory across forms, reads, and writes.
3. **Local browser when needed**: Need to log in, pass a security check, or review a form before submitting? `webrail` opens your local browser automatically. If a site changes, it re-learns the new path.

Out of the box, `webrail` provides **3,363 catalog actions across 1,070 sites** (median recorded direct latency 227 ms across 3,320 timed entries; 4 starter blueprints bundled offline + 3,363 actions via the hosted public catalog; 259 write actions including 105 cart-add workflows: 62 with recorded timings, 43 without recorded timings), including GitHub, Hugging Face, SEC EDGAR, stores, and job boards.

## Measured benchmarks

Measured live on macOS arm64 (16 Dec 2026, same machine, same network). Lower is better.

| Task | Tool | Time | Est. input tokens | Browser memory |
|---|---|---:|---:|---:|
| **Fill & submit a 6-field form** (`/demo/ap402`) | **webrail** (Run 2+) | **1 ms** *(Run 1: 138 ms; 1 ms local; 145-1,130 ms across live benchmark tasks)* | **0** *($0.00)* | **0 MB** |
| | `@playwright/mcp` (5 turns) | 623 ms | 28,296 *($0.09)* | 670 MB |
| | Playwright (raw HTML) | 121 ms | 1,072 | 296 MB |
| **Search, check stock & add to cart** (`fellowproducts.com`, 3-step write) | **webrail** (3 steps) | **1,130 ms** *(21.1x faster)* | **0** *($0.00)* | **0 MB** |
| | `@playwright/mcp` (5 turns) | 23,881 ms | 90,687 *($0.28)* | 2,165 MB |
| | Playwright (raw HTML) | 8,647 ms | 1,283,809 | 1,467 MB |
| **Submit a legacy SAFER web form (no API key)** (`safer.fmcsa.dot.gov`, USDOT 80806) | **webrail** | **145 ms** *(6.6x faster)* | **0** *($0.00)* | **0 MB** |
| | `@playwright/mcp` (3 turns) | 958 ms | 28,297 *($0.09)* | 697 MB |
| | Playwright (raw HTML) | 323 ms | 12,987 | 333 MB |
| **Compare 3 live stores in parallel** (`allbirds` + `cotopaxi` + `fellow`) | **webrail** (`Promise.all`, concurrent) | **271 ms** *(38.2x faster)* | **0** *($0.00)* | **0 MB** |
| | `@playwright/mcp` (3 tabs, sequential stdio) | 10,339 ms | 67,715 *($0.21)* | 3,545 MB |
| | Playwright (raw HTML) | 3,141 ms | 1,962,246 | 2,124 MB |

### 5 live lookup tasks on WebVoyager sites (He et al. ACL 2024)

Head-to-head across 5 public, non-gated sites from WebVoyager's 15-site suite (16 Dec 2026, macOS arm64): 3 `webrail` runs per site checking returned extracted items versus 1 fresh isolated `@playwright/mcp` browser per site checking snapshot length (`> 5,000 chars` on 4 of 5 sites). Combined sum of 3-run site medians: **283 ms** (warm-only median: **272 ms**, cold first run: **705 ms**; **`21.1x`** / **`8.5x`** faster), **$0.00 repeat cost**, **0 AI tokens**, **0 MB RAM** vs `@playwright/mcp` **5,963 ms**, **91,938 est. input tokens ($0.29)**, **801 MB avg (861 MB peak) RAM**.

| WebVoyager site | Task | `@playwright/mcp` | `webrail` (repeat) | Speedup |
|---|---|---:|---:|---:|
| **GitHub** | Trending repositories | 760 ms · 11,707 tok · 792 MB | **92 ms** · $0.00 · 0 MB | **8.3x** |
| **Hugging Face** | Trending AI models | 979 ms · 16,304 tok · 807 MB | **51 ms** · $0.00 · 0 MB | **19.2x** |
| **arXiv** | Search `"web agent"` papers | 1,625 ms · 34,752 tok · 775 MB | **23 ms** · $0.00 · 0 MB | **70.7x** |
| **BBC News** | Latest technology headlines | 1,299 ms · 20,667 tok · 861 MB | **91 ms** · $0.00 · 0 MB | **14.3x** |
| **Apple** | App Store search `"spotify"` | 1,300 ms · 8,508 tok · 768 MB | **26 ms** · $0.00 · 0 MB | **50.0x** |

*WebVoyager sites behind personal logins, geo-locks, or anti-bot walls (e.g. Google Flights, Booking, Coursera) are excluded because webrail never bypasses CAPTCHAs or WAFs. WebVoyager ran 3 `webrail` runs per site checking returned extracted items vs 1 fresh isolated `@playwright/mcp` browser per site checking snapshot length (`> 5,000 chars` on 4 of 5 sites). `Est. input tokens` uses `Math.ceil(chars / 4)` on live captured MCP snapshots and schemas (not provider-billed tokenizer counts), priced at $3/$15 per 1M input/output tokens combining those single-pass input estimates with modeled `@playwright/mcp` output token assumptions: `/demo/ap402` 450 out ($0.0916 -> $0.09), `fellowproducts.com` 764 out ($0.2835 -> $0.28), `safer.fmcsa.dot.gov` 264 out ($0.0889 -> $0.09), 3-store comparison 351 out ($0.2084 -> $0.21), and WebVoyager 5-site total 760 out (GitHub 148, Hugging Face 152, arXiv 155, BBC News 151, Apple 154; $0.2872 -> $0.29). On the 3-store comparison, `webrail` queries all 3 stores concurrently via `Promise.all` while `@playwright/mcp` executes 3 tabs sequentially over stdio. Memory sums the full Chromium process tree RSS.*

## Connect to your agent (MCP)

### Option A: `@playwright/mcp` 1-line drop-in (`webrail playwright-mcp`, 11 tools)

Exposes 8 compatible `browser_*` tools (`browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_press_key`, `browser_select_option`, `browser_navigate_back`, `browser_close`) plus 3 native tools (`webrail_run`, `webrail_page_state`, `webrail_scan_site`). Direct HTTPS runs first; a local browser launches only when a page needs JavaScript or login.

```bash
# Claude Code
claude mcp add webrail -- npx -y webrail playwright-mcp
```

### Option B: Native MCP (`webrail mcp`, 7 tools) & other clients

```bash
# Codex CLI
codex mcp add webrail -- npx -y webrail mcp

# Cursor (writes ~/.cursor/mcp.json)
npx -y webrail init cursor

# Discover built-in sites & actions locally
npx -y webrail discover

# Remote Streamable HTTP MCP (ChatGPT and remote hosts)
# https://api.webrail.dev/mcp  (Authorization: Bearer <your-api-key>)
```

Native tools: `webrail_discover`, `webrail_run`, `webrail_fanout`, `webrail_page_state`, `webrail_scan_site`, `webrail_learn`, and `webrail_act`. See [docs/MCP_SETUP.md](./docs/MCP_SETUP.md) for full client configs.

## Playwright SDK (Keep your existing code)

Wrap the Playwright `page` you already have with `accelerate(page)`. Supported sites answer directly over HTTPS; everything else continues running in your browser. If you have not installed Playwright's browser binary yet, run `npx playwright install chromium` once first.

```ts
import { chromium } from "playwright";
import { accelerate } from "webrail";

// First time only: npx playwright install chromium
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  const fast = accelerate(page);

  // Query multiple stores in parallel (~0.2s, runs over HTTPS without opening extra browser tabs, 0 execution AI tokens)
  const [shoes, wallets, kettles] = await Promise.all([
    fast.search("allbirds.com", "runner", { limit: 5 }),
    fast.search("ridge.com", "wallet", { limit: 5 }),
    fast.search("fellowproducts.com", "kettle", { limit: 5 }),
  ]);

  // Passthrough fallback to your existing Playwright code on any miss
  const safe = await fast.runOrFallback("example.com", "custom_action", {}, async (p) => {
    await p.goto("https://example.com");
    return p.title();
  });

  // Watch in browser: fill live inside your existing tab (pauses before submit unless autoSubmit: true)
  const draft = await fast.run("example.com", "fill_form", { name: "Ada" }, {
    showBrowser: true,
    autoSubmit: false,
  });

  // Download PDFs, PNGs, or CSVs using the authenticated page context (or selector click + native saveAs)
  const pdf = await fast.download("https://portal.example.com/report.pdf", {
    saveTo: "./report.pdf",
    expectedContentTypes: ["application/pdf"],
  });
} finally {
  await browser.close();
}
```

### Binary & PDF/PNG downloads (CLI & blueprints)

```bash
# Download any PDF, PNG, CSV, or ZIP directly to disk (verifies magic bytes + SHA-256, rejects HTML login walls)
npx -y webrail download https://example.com/report.pdf --out ./report.pdf --expect application/pdf

# Or inspect / save binary URLs cleanly via `webrail read` (never dumps raw binary garbage)
npx -y webrail read https://example.com/report.pdf --out ./report.pdf
```

## Local Studio, Flight Replay & Agent Report Card

```bash
# Local visual workbench (127.0.0.1:8788):
# Interactive local browser vs direct HTTPS race on /demo/ap402, Any-URL Inspector, Catalog browser, and [Watch in browser] switch
npx -y webrail studio

# Grade any public URL's agent-readiness (A+ to F) and export a shareable SVG report card
npx -y webrail report https://github.com --svg ./report.svg

# Replay a recorded run offline (0 network calls) or export a privacy-scrubbed standalone HTML report
npx -y webrail replay --last
npx -y webrail replay --last --export-html ./replay.html
```

## Git lockfiles, Policy-as-Code & offline CI

Pin the workflows your team relies on in Git and verify them offline on every pull request without hitting live websites.

```bash
# Pin a verified workflow into webrail.lock, typed SDK definitions, and offline CI fixtures
npx -y webrail promote ridge.com/search_products --with-ci

# Verify locked contracts offline (0 live network calls)
npx -y webrail check --offline

# Scaffold a GitHub Actions PR verification workflow
npx -y webrail init-ci

# Initialize and test Policy-as-Code rules in webrail.policy.json
npx -y webrail policy init
npx -y webrail policy check example.com write --amount 50 --idempotency-key order-123
```

## Logged-in portals, persistent sessions & Python sidecar

```bash
# Sign in once in a local browser (saves both ~/.webrail/chrome-profile and encrypted portal cookies)
npx -y webrail login https://app.example.com

# Reuse encrypted portal cookies over 0-RAM direct HTTP (automatically captures rotated cookies and recovers on 401)
npx -y webrail run app.example.com list_records --session
npx -y webrail download https://app.example.com/report.pdf --session --out ./report.pdf

# Import an existing Playwright storageState.json or inspect session health & expiry
npx -y webrail session import app.example.com --from ./storageState.json
npx -y webrail session status app.example.com
npx -y webrail session list

# Configure 4-layer persistence: background keepalive, SSO parent re-jump, Vault+TOTP auto-reauth, and MFA webhook alerts
npx -y webrail session configure app.example.com \
  --keepalive-url https://app.example.com/api/ping --keepalive-interval 600 \
  --reauth-strategy http_form --login-url https://app.example.com/login \
  --vault-profile app_portal --totp-vault-field totp \
  --webhook-url https://hooks.slack.com/services/... --webhook-format slack
npx -y webrail session keepalive app.example.com --daemon

# Or sync cookies between live Playwright contexts and 0-RAM direct HTTP in code:
# await fast.syncSession("app.example.com");
# await fast.restoreSession("app.example.com");

# Or attach to an already-open local Chrome session and reuse the active tab
npx -y webrail run example.com fill_form --cdp http://127.0.0.1:9222 --reuse-tab

# Resume cleanly after completing a login or human MFA verification step in Chrome
npx -y webrail resume

# Local-only HTTP sidecar (127.0.0.1:8787) for Python Playwright or other languages
npx -y webrail serve --port 8787 --token "$WEBRAIL_SIDECAR_TOKEN"
```

## Safe by default

- **Zero-PCI (policy guardrail, not PCI DSS certification)**: Payment card fields and checkout flows are hard-blocked before any network call.
- **Local only**: Cookies, sessions, credentials, and traces stay on your machine (`0 bytes uploaded` in local mode). Local config (`~/.webrail/config.json`), encrypted credentials (`~/.webrail/vault.enc.json`, AES-256-GCM), encrypted portal sessions (`~/.webrail/sessions/`, AES-256-GCM, mode 0600), and optional browser profile state (`~/.webrail/chrome-profile`, mode 0700) are stored locally under `~/.webrail/`. Flight traces are stored locally in project-local `.webrail/traces/` when running inside a project (detected via `webrail.lock`, `webrail.policy.json`, `.webrail`, or `package.json`) and in `~/.webrail/traces/` outside a project (or overridden via `WEBRAIL_TRACES_DIR`).
- **Write guardrails**: Supports `--dry-run`, `--idempotency-key` duplicate protection, per-run spend and write caps, and post-action receipt checks.
- **Watch in browser**: Flip `--show-browser` (or the Studio toggle) anytime to watch or take over live in your own browser; stops before final submit unless `--auto-submit` is explicitly set.
- **Zero-Eval & Strict SSRF Guard**: Saved workflows are declarative JSON only (no untrusted code execution). Private/LAN IPs, cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`), and plaintext external `http://` navigations are blocked.
- **Honest Identity & `robots.txt`**: Identifies honestly as `WebrailAgent/1.0 (+https://webrail.dev/bot)` on public page fetches/scans (`public-fetch.ts`) and `WebrailAgent/1.0 (+https://webrail.dev/site/<domain>)` (where `/site/*` 301-redirects to `/bot`) on direct endpoint discovery (`tier15-discovery.ts`) and compiled HTTP execution (`runner.ts`). Public page fetches and site scans (`public-fetch.ts`) enforce RFC 9309 `robots.txt` (`WebrailAgent` group precedence over `*`, 10-minute cache TTL) and re-check `robots.txt` on 3xx redirect hops when `respectRobotsOnRedirect` is active; direct endpoint discovery (`tier15-discovery.ts`) and compiled workflows (`runner.ts`) run via `http-client.ts` with SSRF and policy checks on redirects without `public-fetch.ts` `robots.txt` preflight checks. Standard IP-pinned native direct HTTP does not impersonate browser TLS/header fingerprints by default (optional browser-profile TLS applies only when unpinned transport is explicitly enabled). On HTTP 429/503 for idempotent `GET` requests: numeric `Retry-After <= 2s` is honored for one bounded retry; longer `Retry-After` values (`> 2s`) or HTTP-date headers stop immediately without retrying; responses omitting `Retry-After` perform at most one short jittered retry (350-600 ms) before stopping cleanly, and `webrail` never bypasses CAPTCHAs or anti-bot walls. Non-bypassed boundaries include Amazon `/product-reviews` (login-gated), Best Buy `/product/*` (WAF block; search works), and Reddit search (human verification challenge).
- **Offline & Privacy Controls**: Set `WEBRAIL_NO_AUTO_INIT=1` to opt out of auto-init, `WEBRAIL_OFFLINE=1` or `--offline` to block outbound traffic, and `WEBRAIL_DISABLE_SHARE=1` to disable public schema sharing. Logged-in, internal, and private workflows stay strictly isolated locally.

## Pricing

| Plan | Price | Included |
|---|---|---|
| **Free** | **$0 / mo forever** | Unlimited local & self-hosted runs (MIT), public sites & hosted Remote MCP (5,000 hosted units/day fair-use cap per org and per IP; 120 catalog req/min and 30 hosted exec units/min per API key; multi-domain `webrail_fanout` is weighted by target domain count, e.g. 5-domain fan-out = 5 hosted units; 1 active owner key), Claude Code, Cursor, Playwright SDK, `webrail studio`, 1,070+ live sites, Git lockfiles & offline CI. |
| **Pro** | **$29 / mo** | Managed cloud for teams: sync up to 100 private workflows across your team, 5 active team keys (including the owner key), higher hosted rate limits (600 catalog req/min, 300 hosted exec units/min, no daily hosted cap), 30-day write audit logs, and approval webhooks. |
| **Enterprise** | **Custom** | Unlimited private workflows & custom team seats, self-hosted registry control plane (SSO, RBAC, full CSV/JSON audit exports), dedicated engineering support, and contractual SLA. Email hello@webrail.dev. |

Want to test webrail on your company's portals? Email hello@webrail.dev.

## License

MIT. See [LICENSE](./LICENSE).
