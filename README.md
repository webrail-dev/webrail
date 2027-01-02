# webrail

**Stop paying AI to click buttons. webrail does it for $0, logged in.**

Your agent reads a page or fills in a form one time, and `webrail` saves how. Repeats run without the model, signed in through your own Chrome on your own computer. What was measured, and against what, stands in the tables below. `webrail` uses a fast direct path by default and opens your local browser automatically whenever a page needs a login, security check, or visual review.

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

No Node.js on your computer? On macOS and Linux this installs `webrail` with a Node.js of its own, in your home folder and without administrator rights. After that, type `webrail` where the examples say `npx -y webrail`.

```bash
curl -fsSL https://webrail.dev/install.sh | sh
```

You can [read the script](https://webrail.dev/install.sh) first. The same line updates. With `| sh -s -- --uninstall` at its end it removes what it has installed and keeps your sign-ins.

To watch an interactive local browser vs direct HTTPS form-fill race on `/demo/ap402`, launch Local Studio in its own terminal (`127.0.0.1:8788`, Ctrl+C to stop):

```bash
npx -y webrail studio
```

## How it works

1. **Run 1 learns the workflow once**: Your agent completes the task once. `webrail` records the clean path and verifies the result.
2. **Repeat runs cost $0 ($0.00 execution AI cost)**: Subsequent runs finish in 1 ms locally or 145-1,130 ms across the live benchmark tasks below (227 ms median across 3,320 timed catalog entries) with 0 AI tokens (1,000 at once fit on one machine) across forms, reads, and writes.
   Lists that go on over several pages are followed: compile checks that page 2 returns more of the same records, and asking for more than one page holds (`--limit 50`) then reads up to 10 pages.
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

1,000 repeat runs at once on one Mac (M5 Pro, 64 GB) finish in 0.7 s with under 500 MB of memory (`npx -y webrail bench concurrency`, against a local test server that answers after 200 ms; live sites set their own rate limits).

### 5 live lookup tasks on WebVoyager sites (He et al. ACL 2024)

Head-to-head across 5 public, non-gated sites from WebVoyager's 15-site suite (16 Dec 2026, macOS arm64): 3 `webrail` runs per site checking returned extracted items versus 1 fresh isolated `@playwright/mcp` browser per site checking snapshot length (`> 5,000 chars` on 4 of 5 sites). Combined sum of 3-run site medians: **283 ms** (warm-only median: **272 ms**, cold first run: **705 ms**; **`21.1x`** / **`8.5x`** faster), **$0.00 repeat cost**, **0 AI tokens**, **0 MB RAM** vs `@playwright/mcp` **5,963 ms**, **91,938 est. input tokens ($0.29)**, **801 MB avg (861 MB peak) RAM**.

| WebVoyager site | Task | `@playwright/mcp` | `webrail` (repeat) | Speedup |
|---|---|---:|---:|---:|
| **GitHub** | Trending repositories | 760 ms · 11,707 tok · 792 MB | **92 ms** · $0.00 · 0 MB | **8.3x** |
| **Hugging Face** | Trending AI models | 979 ms · 16,304 tok · 807 MB | **51 ms** · $0.00 · 0 MB | **19.2x** |
| **arXiv** | Search `"web agent"` papers | 1,625 ms · 34,752 tok · 775 MB | **23 ms** · $0.00 · 0 MB | **70.7x** |
| **BBC News** | Latest technology headlines | 1,299 ms · 20,667 tok · 861 MB | **91 ms** · $0.00 · 0 MB | **14.3x** |
| **Apple** | App Store search `"spotify"` | 1,300 ms · 8,508 tok · 768 MB | **26 ms** · $0.00 · 0 MB | **50.0x** |

*WebVoyager sites that need a personal login, depend on the country or ask whether you are a person (e.g. Google Flights, Booking, Coursera) were left out of this measurement. WebVoyager ran 3 `webrail` runs per site checking returned extracted items vs 1 fresh isolated `@playwright/mcp` browser per site checking snapshot length (`> 5,000 chars` on 4 of 5 sites). `Est. input tokens` uses `Math.ceil(chars / 4)` on live captured MCP snapshots and schemas (not provider-billed tokenizer counts), priced at $3/$15 per 1M input/output tokens combining those single-pass input estimates with modeled `@playwright/mcp` output token assumptions: `/demo/ap402` 450 out ($0.0916 -> $0.09), `fellowproducts.com` 764 out ($0.2835 -> $0.28), `safer.fmcsa.dot.gov` 264 out ($0.0889 -> $0.09), 3-store comparison 351 out ($0.2084 -> $0.21), and WebVoyager 5-site total 760 out (GitHub 148, Hugging Face 152, arXiv 155, BBC News 151, Apple 154; $0.2872 -> $0.29). On the 3-store comparison, `webrail` queries all 3 stores concurrently via `Promise.all` while `@playwright/mcp` executes 3 tabs sequentially over stdio. Memory sums the full Chromium process tree RSS.*

## Connect to your agent (MCP)

### Option A: `@playwright/mcp` 1-line drop-in (`webrail playwright-mcp`, 16 tools)

Exposes 10 compatible `browser_*` tools (`browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_press_key`, `browser_select_option`, `browser_navigate_back`, `browser_wait_for`, `browser_take_screenshot`, `browser_close`) plus 6 native tools (`webrail_run`, `webrail_code`, `webrail_fanout`, `webrail_page_state`, `webrail_scan_site`, `webrail_repair`). Direct HTTPS runs first; a local browser launches only when a page needs JavaScript or login, including pages whose HTML still shows a placeholder such as `--` or "Loading". Cookies carry over from direct reads into the browser, and controls inside iframes get refs like any other. What your agent does in the browser is saved as an action when it closes the page or moves on, so the next time needs no browser (`WEBRAIL_LEARN=off` turns this off). Add `--session` to browse with sign-ins you saved with `webrail login`.

```bash
# Claude Code
claude mcp add webrail -- npx -y webrail playwright-mcp
```

### Option B: Native MCP (`webrail mcp`, 11 tools) & other clients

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

Native tools: `webrail_discover`, `webrail_run`, `webrail_code`, `webrail_fanout`, `webrail_page_state`, `webrail_scan_site`, `webrail_checkout`, `webrail_watch`, `webrail_learn`, `webrail_act`, and `webrail_repair`. On the Enterprise plan, `webrail_do` takes the place of `webrail_code`: your agent hands over the task, and our AI (Claude) writes the function. See [docs/MCP_SETUP.md](./docs/MCP_SETUP.md) for full client configs.

`npx -y webrail --help` lists every command by task. Add `--help` to any command for its options and examples.

## Teach it a new site

```bash
# See the forms, feeds and possible actions on a page, and keep the actions it found
npx -y webrail scan https://www.allbirds.com --verify --save

# Save something you do on a site as an action, then run it again without a browser
npx -y webrail compile https://books.toscrape.com/ list_books
npx -y webrail run books.toscrape.com list_books --limit 2
```

`compile` prints what it saved:

```json
{
  "ok": true,
  "blueprintId": "books.toscrape.com/list_books",
  "visibility": "public",
  "verifiedDirect": true,
  "llmTokensUsed": 0,
  "inputs": {},
  "sampleItems": [{ "title": "Tipping the Velvet", "price": 53.74, "url": "https://books.toscrape.com/catalogue/tipping-the-velvet_999/index.html" }]
}
```

It tries direct HTTPS first. If the page needs a browser, a window opens: do the task once, then close the tab.

| Add | When |
|---|---|
| `--private` | The action must stay with you and your team. It is never offered to the shared catalog |
| `--profile` | The page needs the sign-in you saved with `webrail login <url>` |
| `--llm` | The built-in rules cannot find the data. Set `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or `GEMINI_API_KEY`. The model is used once, to write the action. Cookies, tokens, emails and phone numbers are removed from what it reads |

## Say what you read, and it is read again

Your agent opens a page, reads it, and tells `webrail_learn` what it read. webrail finds where these values stand, and from then on `webrail_run` reads the same facts for other things on the site, without a model:

```json
{
  "url": "https://books.example.com/book/17", "intent": "get_book",
  "given": { "book": "17" }, "example": { "title": "Emma", "price": "$4.99" },
  "another": { "given": { "book": "23" }, "example": { "title": "Persuasion", "price": "$5.20" } }
}
```

- **`another` is a second thing that you have read too.** The action is tried on it before it is saved. Two things that look different from each other show more than two that look alike.
- **`where` says the place** when the values are not found by themselves: a selector, `{"label": "Price"}` for the word beside it, or a path in the data. `source` in the answer shows how the page is written.
- **It says what it does not know.** `confirmed` is true only when what you read came out again. Facts that could be meant in two ways are in `unsure`, and a fact that is missing in a later run is named in `check`.

A page is asked for plainly first, and a browser is opened only when that is not enough. A site that lets no browser in and answers a plain request is read that way. When a site refuses both, you are told so.

Two examples can still look alike where a third thing is different, so look at the first few answers for other things.

## Your agent does it once, webrail repeats it

Ask your agent for something you'll need again: "Set the priority of ticket 1042 to high, and remember how." It writes one short function with `webrail_code`, and webrail does the task with it and keeps it on your computer. From then on `webrail_run` does it with other values, and no model is asked. No key and no second AI is needed for this: the agent that you work with writes it.

```json
{ "domain": "desk.example.com", "intent": "set_priority", "params": { "ticket": "1043", "priority": "low" } }
```

- **Nothing is sent while it is being written.** webrail does everything up to the moment of sending and shows the agent what the site would get. Saving it does the task, once.
- **The right record.** Right before something leaves, a second function reads from the site which record it is about. It is not told what was asked for. When the two differ, nothing is sent.
- **Done means that the site shows it.** A third function looks at the site before and after. Without it there, the answer is `ok: false`.
- **When the site has changed,** the run fails, says so, and hands the agent what it needs to write the function anew. Runs that still fit need no model.
- **The function is locked in.** It runs in a process of its own without files, shell or other programs. Pages, requests and files go through webrail, under the rules of your `webrail.policy.json`.
- **It stays with you.** Functions stay on your computer, in `~/.webrail/code`. If you have an account and our AI (Claude) fixes one for you, we get the fixed function too, so webrail can keep working on that site. It never includes your passwords or cookies, and your data is removed before it's sent.

Where this does not hold:

- **Kept back is what a page and its workers send.** Not kept back are a shared worker, the service worker of a site that you are signed in to, and a form that a page sends dozens of times in a moment.
- **A site that puts a change in its own storage first** (Local Storage) can send it the next time it is opened.
- **A site that hands out a new sign-in at each visit and keeps it in IndexedDB** can ask you to sign in again after your agent has looked around.
- **An order or a table that a page saves row by row**, each to another address than the first and with pauses of 0.4 seconds or more, can be told as done before the last rows are there. Let the function that checks read the last row.

You have a Playwright script already, for Node or Python? `npx -y webrail wrap script.mjs` (or `script.py`) runs it as it is, signed in where you are, and takes an empty result for a failure. See [docs/WRAP.md](./docs/WRAP.md).

## Do it once by hand, repeat it with other values

Let your agent do something on a page with `webrail_act`: put a product into the cart, fill in a form. When it is done, it finishes with the words on the page that say so, and the steps are saved:

```json
{ "action": "finish", "sessionId": "act_…", "intent": "add_to_cart", "actionKind": "write", "proof": "Added to your cart" }
```

From then on `webrail_run` does the same on another page of the site, or with other values, in a hidden browser and without a model:

```json
{ "domain": "shop.example.com", "intent": "add_to_cart", "params": { "page_url": "https://shop.example.com/products/oak-lamp" } }
```

With `webrail playwright-mcp` the steps are saved by themselves when the page is closed, and the agent is asked once whether it worked.

- **It counts as done only when the page shows it again.** The site has to have answered, and new words in the main part of the page are asked about first. Anything else comes back as `ok: false`.
- **On a site that you signed in to with `webrail login`, "did it work?" is asked once for the whole site.** After that the words come back as `news`, and the agent decides by them. Such a run stays `ok: false` until the page is known.
- **What is new is asked once.** New words after the last press, a box over the page or a button that changed come back as a `question`. The agent reads it and passes `answer`, or you use `webrail answer`. The answer is remembered with the action.
- **It looks before it presses.** A button is known by its name and by what stands around it, such as the row of a table or the heading over it. When that has changed on the page the action was saved on, nothing is pressed and you are asked. Another page (`page_url`) says other things, so there the button has to stand in the same place, seen from the heading of the page. Any other place is asked about once, even when it is the only button of that name, because it can belong to something that the page only recommends.
- **It stays on the page you asked for.** When the site leads somewhere else or says that the page is gone, nothing is pressed. The result tells in `doneOn` which page it was, which heading stood over it and what stood beside the button.
- **It does not compare which tab is highlighted or which entry is chosen.** Where only that says whose list it is, save the action at an address that belongs to that list.
- **The last button is pressed once in a run**, however long the site takes. Give an `idempotencyKey`, and a second run with the same key does not send it again.
- **Paying stays with a person.** Buttons and pages that take a payment are left to them.

When a site asks whether you are a person, a repeat that changes something stops and says so.

### Read a change back

On a page that you sign in to, let your agent name a reading action that shows the change. Teach the reading first with `webrail_learn`, then finish the change with `seenBy`:

```json
{ "action": "finish", "sessionId": "act_…", "intent": "update_note", "actionKind": "write", "seenBy": { "intent": "get_note", "params": { "customer": "41" } } }
```

Every later run reads it before and after the change. The answer has `shownBy` with what stands there now, and nobody is asked whether it worked.

- **`ok: true` means that what was entered stands there now.** It does not mean that somebody agreed to it. An order can stand in the list as declined. When the page says something that it did not say when you taught it, `check` and `alsoSaid` tell you, so read them.
- **When the page says "saved" and the value is not there**, the run is not called done. The same goes for a list that shows only its first entries: look yourself before you send it again.
- **What is entered and not shown by the reading** is named in `shownBy.notShown`.
- **When the value stood there already before the run**, the reading says nothing about this time, and `check` says so. You see that when you try the same value twice.

## Search many stores or job boards at once

Run `npx -y webrail init` once first: it connects the shared catalog.

```bash
npx -y webrail commerce search bottle --domains fellowproducts.com,cotopaxi.com --sortBy price_asc
npx -y webrail jobs search engineer --domains stripe.com,linear.app --remote
```

```json
{
  "ok": true,
  "storesQueried": 2,
  "storesSucceeded": 2,
  "products": [{ "domain": "fellowproducts.com", "title": "Carter Move Mug", "price": 20.63, "currency": "USD", "inStock": true, "url": "https://fellowproducts.com/products/..." }]
}
```

The SDK has the same search and the steps after it, on `accelerate(page)` or, without Playwright, on `createWebRail()`:

| Call | What you get |
|---|---|
| `fast.commerce.search({ query, domains, maxPrice, inStockOnly, sortBy })` | One product list from all stores |
| `fast.commerce.getProduct(domain, handle)` | Price, stock and `variantId` of one product. Stores that limit requests answer `ok: false` (HTTP 429) |
| `fast.commerce.addToCart(domain, variantId, 1, { dryRun: true })` | A preview of the cart request. Leave out `dryRun` to send it |
| `fast.commerce.checkoutHandoff(domain, variantId)` | The same, plus `checkoutUrl` for a person to open and pay |
| `fast.commerce.checkout.prepare({ domain, items, buyer, maxTotal })` | The final price with shipping and tax, the shipping choices, and `payUrl`, the store's own page to pay on. Orders nothing |
| `fast.commerce.checkout.open(domain, checkoutId)` | Shows that page to the person in their browser and tells you when it is paid, with the order. `status` and `cancel` take the same two arguments |
| `fast.jobs.search({ query, domains, remoteOnly, limitPerBoard })` | One job list from all companies |

Agents get this as one tool call: `webrail_fanout` with `{ "category": "commerce", "domains": [...], "query": "bottle" }`, up to 50 sites.

## Hear about changes

```bash
npx -y webrail watch allbirds.com search_products --query "wool runner" --on price-drop,back-in-stock
npx -y webrail watch app.example.com list_invoices --session --every 1d --webhook https://hooks.slack.com/services/...
npx -y webrail watch check          # look now and print only what is different
npx -y webrail watch background on  # keep checking whenever you are logged in to this computer
```

webrail remembers how a list looks and tells you what is different: a lower price, back in stock, a new entry, another status. It works with every saved action that reads, also on sites you are signed in to. Agents do the same with `webrail_watch`. What was seen stays on your computer, encrypted. A site that does not answer is never reported as empty.

## Share signed-in workflows with a team

Everyone signs in on their own computer. Only the action is shared: cookies and passwords are never part of it.

```bash
# You: sign in, save the action, put it in the project
npx -y webrail login https://app.example.com
npx -y webrail compile https://app.example.com/invoices list_invoices --private --profile
npx -y webrail promote app.example.com/list_invoices   # commit webrail.lock and .webrail/

# A teammate, in the same project
npx -y webrail login https://app.example.com
npx -y webrail run app.example.com list_invoices --session
```

The first time, webrail shows your teammate what the action does and asks whether to use it. For an agent, they run `npx -y webrail trust` once in the project. A CI workflow isn't asked. Actions that only read public pages run without asking.

A server without a saved sign-in can use a cookie or token from the vault instead: run the `webrail vault set` command that `compile` prints.

| Share through | Plan | How it reaches the team |
|---|---|---|
| Git | Free | With the project, as above |
| Your team space | Enterprise | Everyone runs `npx -y webrail init --key <team key>` once, and `npx -y webrail account share-team on` to keep their private actions there. After that `compile --private` syncs by itself (`"syncedToPrivateVault": true`). Add `--no-share` to keep an action on your computer |
| Your own registry server | Enterprise | The same, with `npx -y webrail init --registry https://registry.example.com --key <team key>` |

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

### Code you already have gets faster by itself

After `accelerate(page)`, use `page` as before. On the first run webrail checks which of the values your code reads already stand in what the server sends. From the second run those pages load without scripts and pictures, in the same browser and with the same results:

```ts
const page = await browser.newPage();
accelerate(page);                                   // the only new line

await page.goto("https://example.com/products");
const names = await page.locator(".product h2").allTextContents();
```

A page is loaded in full, as always, when a script writes one of the values, when a value is missing, when your code clicks or types there, and when it listens to requests. Each page is compared again after a day. `accelerate(page, { fastPages: false })` turns it off. It works with Chromium that Playwright started.

More on the same object:

| Call | Use it to |
|---|---|
| `fast.read(url)` | Read any public page as structured text, without a browser |
| `fast.scan(url)` | Show the forms, feeds and possible actions on a page |
| `fast.learn({ url, intent })` | Save an action from a page. Returns `{ ok, blueprint, items }` |
| `fast.discover({ domain })` | List the actions saved on this computer |
| `fast.act.open({ url })`, `.step({ sessionId, action, ref })`, `.finish({ sessionId, intent })` | Click through a page once and save it as an action |
| `fast.snapshot()` | Get the open page as short text with a ref for each control: `[e4] link: Travel` |
| `fast.getStats()` | See `directCalls`, `browserCalls` and `estimatedMsSaved` |
| `accelerate(page, { onAccelerationEvent: (ev) => log(ev.type, ev.domain) })` | Get an event for each direct call, browser call and newly saved action |

Ready-to-run code is in [examples/](./examples): AI SDK, OpenAI Agents SDK, LangGraph, a shopping flow, and Python.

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

# Own the site? Publish its actions in /.well-known/webrail.json: they are used first and marked as official
# (format: docs/SITE_OWNERS.md), and the grade counts the file once an action in it is valid

# Replay a recorded run offline (0 network calls) or export a privacy-scrubbed standalone HTML report
npx -y webrail replay --last
npx -y webrail replay --last --export-html ./replay.html
```

- `npx -y webrail doctor` checks Node.js, the browser, your MCP clients and the project files, and prints how to fix what is missing.
- `npx -y webrail stats --card` prints the time and money saved on this computer as a receipt you can share.
- `npx -y webrail dashboard` opens your account page: usage, private actions and team (after `webrail init`).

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

**Typed calls.** `promote` also writes types for your project, so your editor knows each action and its fields:

```ts
import { WebRailRunner, createTypedClient } from "webrail";
import type { WebRailTypedClient } from "./.webrail/generated.js";

const rail = createTypedClient<WebRailTypedClient>(new WebRailRunner());
const { items } = await rail.ridge.searchProducts({ query: "wallet" });
```

**Your action as an agent tool.** `npx -y webrail promote ridge.com/search_products --pin-mcp` adds `project_ridge_com_search_products` to the tools of `webrail mcp` in this project (up to 5).

**Your own tests without the network.** Record real answers once, then replay them. An answer that was not recorded fails with `VCR_FIXTURE_MISSING` instead of calling the site:

```bash
WEBRAIL_MODE=record npm test                     # saves answers in .webrail/fixtures/
WEBRAIL_OFFLINE=1 WEBRAIL_MODE=replay npm test   # uses them, no network calls
```

## Your sites

Every site you use through webrail is saved, checked and repaired for you. You see them wherever you already are:

- **In your agent.** Claude Code, Codex and Cursor know your saved sites from the first message, so "what's new on Slashdot?" runs your saved action instead of opening a browser. Ask "which sites do I have in webrail?", or pick the `sites` prompt.
- **In the terminal.** `npx webrail` shows your sites, what was repaired, what needs you, and what you have saved so far.
- **As a page.** `npx webrail studio` opens on the same overview, with a button that checks every site while you watch.

```bash
npx -y webrail                # your sites at a glance
npx -y webrail sites check    # run each one now and repair the ones whose page changed
npx -y webrail promote <domain>/<intent>   # save one in the repository, so everyone who pulls it has it
```

While `webrail mcp` or `webrail playwright-mcp` is open, sites are checked by themselves: once a day, or every 4 hours for lists that change completely within a day. Checks run on your machine with your own sign-ins and never run an action that changes data. Set `WEBRAIL_SITE_CHECKS=off` to turn them off.

### How a site is repaired

A page that changes is repaired by itself, during a check or right when you use it:

1. **Without AI.** webrail remembers fingerprints of the last records an action returned and looks for those records on the changed page, then on the rest of the site, then in what the site loads in a browser. A repair is kept only if it returns the same list with the same fields.
2. **With the agent you already use.** If the old records are nowhere to be found, your agent opens the page and shows webrail where the list is now (`webrail_repair`). It does this by itself the next time it uses webrail. You do not have to do anything. To let your own Codex or Claude Code fix things while you're away too, connect it once: `npx -y webrail agent`.
3. **With our AI (Claude).** If your agent isn't running, ours fixes it for you, up to 3 times a month when you sign up with GitHub. On the Enterprise plan, it's always on.
4. **Without an agent**, on a server for example, give webrail a model key: set `WEBRAIL_LLM_API_KEY` and `WEBRAIL_LLM_PROVIDER` (`anthropic`, `openai` or `gemini`). For pages behind a sign-in also set `WEBRAIL_ALLOW_LLM_SYNTHESIS=true`, because their text is then sent to that model.

webrail stops and asks you only when you have to sign in again. When an action reads from another address than before, you are told which one.

While it repairs, webrail opens only addresses of the same site. With your sign-in it opens nothing but the action's own page, the home page and plain lists, and it saves no address that needs a token or a personal number. The fingerprints stay on your machine, sealed with a key of that machine, and the records themselves are not stored.

## Sign in once and stay signed in

```bash
npx -y webrail login https://app.example.com          # sign in once in the window that opens, then close it
npx -y webrail run app.example.com list_records --session
npx -y webrail download https://app.example.com/report.pdf --session --out ./report.pdf
```

While you sign in, webrail ticks "stay signed in" and learns the login page, the company sign-in behind it, and a request that shows whether the session is alive. From then on it looks after the session while `webrail mcp` or `webrail playwright-mcp --session` is running:

| The site | What webrail does |
|---|---|
| Signs you out after some time without use | Visits it in time. If it signs out sooner than expected, webrail visits more often |
| Renews its cookies or tokens | Keeps the new ones |
| Ends every session after a fixed time | Learns that time and signs in again shortly before |
| Uses "Continue with Google", Microsoft, Okta or another company sign-in | Goes through it again with the sign-in you made there, picks the account you picked, and presses the buttons you pressed there. It stops at a password, a code or a permission |
| Ties the session to one browser | Lets the browser you signed in with renew it |
| Asks for the password again | Signs in with a passkey or password, if you let webrail keep one (below) |
| Asks for something only you can do | Tells you once, with a link that works for 24 hours: `npx -y webrail resume` |

When a page stops it, sign in once more: webrail sees which button gets past that page and presses it the next time. It keeps only hashes, on your computer: no text you typed, no names, no addresses. It presses such a button once, and only when the same app asks for the same thing and the page says exactly the same as before. Where a password or a code has to be typed it presses nothing, and a button that gives a permission stays yours. Some providers ask for one at every sign-in: Facebook for "Continue as", Apple for your password. There webrail tells you, and you sign in again. `webrail session status <site>` shows what it knows, and `webrail session forget <site>` removes it.

To let it sign in without you after the site ends a session, choose one:

```bash
npx -y webrail login https://app.example.com --save-password   # also keeps what you type, encrypted, for this site only
npx -y webrail login https://app.example.com --add-passkey     # creates a passkey for webrail in your account settings
```

Some sites also send a code by mail. webrail asks you for it, unless you let it take the code out of your mailbox:

```bash
npx -y webrail codes on      # asks first, then you sign in to your mailbox in the window that opens
npx -y webrail codes         # whether it is on, and each time it was used
npx -y webrail codes off     # signs out of the mailbox on this computer and forgets it
```

It is off until you turn it on in a terminal and sign in to the mailbox yourself, and webrail gives that sign-in to no agent. The mailbox is opened only while a site is asking for a code, in a hidden browser on your computer. webrail reads the list of messages and opens a new one only when it seems to come from that site, which marks it as read. The code is typed into the page of that site, and webrail saves neither the code nor any mail. No mail and no code goes to your agent, to an AI or to webrail's server.

```bash
npx -y webrail session status app.example.com         # state, next check, and what was learned about the site
npx -y webrail session autostart on                   # keep sessions alive while no agent is running (macOS, Linux, and new on Windows)
npx -y webrail login https://app.example.com --profile work   # a second account, in a browser of its own
npx -y webrail logout                                 # delete every session, browser profile and saved sign-in
npx -y webrail session delete app.example.com         # the same for one site
```

### Setting it up by hand

For servers without a window, or to replace something webrail learned:

```bash
# Bring a sign-in from Playwright, then learn how to keep it
npx -y webrail session import app.example.com --from ./storageState.json
npx -y webrail session learn app.example.com

# Store the password. Each command asks for the value and does not show it
npx -y webrail vault set app_portal.username --host app.example.com
npx -y webrail vault set app_portal.password --host app.example.com
npx -y webrail vault set app_portal.totp --host app.example.com   # only for sites with a one-time code

# Login fields are found automatically, or name them with --username-selector / --password-selector
npx -y webrail session configure app.example.com --reauth-strategy browser_form \
  --login-url https://app.example.com/login --vault-profile app_portal --totp-vault-field totp \
  --webhook-url https://hooks.slack.com/services/... --webhook-format slack

# Keep every session alive in a container or a background service
npx -y webrail session keepalive --all --daemon
```

```bash
# In code: share a sign-in between Playwright and direct HTTPS
# await fast.syncSession("app.example.com");
# await fast.restoreSession("app.example.com");

# Use a Chrome window that is already open
npx -y webrail run example.com fill_form --cdp http://127.0.0.1:9222 --reuse-tab

# On a Mac, sites that block webrail are read in a new tab of the Chrome you use every day, signed in as you.
# It only reads and asks you before the first page. You can turn it off. Some features may be limited then because
# some sites can only be read this way.
npx -y webrail chrome off
npx -y webrail chrome status

# Local HTTP server (127.0.0.1:8787) for Python Playwright or other languages
# Prints a token for this run; set WEBRAIL_SIDECAR_TOKEN to keep the same one
# POST /v1/read and /v1/scan take {"url": "..."}. POST /v1/run accepts "options": {"useSession": true}
npx -y webrail serve --port 8787
```

Good to know:

- **Where it is kept**: sessions, passwords and passkeys are encrypted on your computer and never sent to webrail. On a Mac the key is in your login keychain and on Windows it is sealed for your Windows account (DPAPI), so a copy of the folder alone cannot be opened; elsewhere it is a file next to the data. The browser profile that `webrail login` keeps is protected only by your user account. Programs you run can read what you can read, so protect the computer itself, or set a passphrase (see Servers and containers). If the computer is lost, sign in again: your own password and passkeys at the site are not affected.
- **Choosing the check yourself**: `--keepalive-url` should return 401 when signed out. If signed-out visitors get the same page, `keepalive` says so and does not count it as a live session; `--keepalive-expect "<text only signed-in users see>"` settles it.
- **Notices and terms at the sign-in**: some sites show a notice each time, over the form or after the password, such as "This system is monitored". When webrail signs in again it presses what you pressed there the first time, also when the text has changed since. Where you have not shown it, it goes on with the only button, or your agent says once which button goes on. The rights that an app asks for at Google and other providers stay with you. In an app with only a few buttons one that you pressed right after signing in can be pressed once more, when the page you ended on is gone.
- **Turning it off**: `WEBRAIL_NO_KEEPALIVE=1` stops the background visits.
- **Failed sign-ins**: when a site turns the saved password down twice, webrail does not send it again until you save a new one or sign in yourself. This keeps a changed password from locking the account. After other failures it pauses (30 minutes, then longer). Either way the webhook is called once, with a resume link that works for 24 hours.
- **403 is not a sign-out**: when the session is alive but the account lacks access, the run returns `PERMISSION_DENIED` and does not sign in again.
- **Identity providers**: passwords are filled only on the site of `--login-url`. If signing in moves to another site, allow both on the secret: `webrail vault set app_portal.password --host app.example.com,login.example-idp.com`.
- **Servers and containers**: by default, except on a Mac and on Windows, the encryption key is a file next to the encrypted data. Set `WEBRAIL_VAULT_PASSPHRASE` and `WEBRAIL_SESSION_PASSPHRASE` before you store anything to use your own passphrase and no key file. Without a terminal, pipe the secret in: `printf %s "$PASSWORD" | npx -y webrail vault set app_portal.password --host app.example.com --stdin`.
- **Mac keychain**: a key made by an earlier version moves to the keychain the first time it is used, and a folder with the name of the key file takes its place. Leave it there, and restart other programs that still run an earlier version: they stop with an error until then. A backup made before the move still holds the old key file. Over SSH the keychain is locked until you run `security unlock-keychain`. To keep the keys in files instead, set `WEBRAIL_KEYCHAIN=off` everywhere webrail runs, also in the settings of your MCP clients, and run `webrail session list` and `webrail vault list` once in Terminal on the Mac itself.
- **Windows**: a key made by an earlier version is sealed the first time it is used. It is then in `vault.key.sealed` and `session.key.sealed`, and a folder with the name of the key file takes its place. Keep both. The background check of `webrail session autostart` starts anew by itself; restart other programs that still run an earlier version, because they cannot read the key. A backup made before still holds the old key file. Windows does not open the key over SSH, in another account or on another computer. To keep the keys in files instead, set `WEBRAIL_KEYCHAIN=off` in the same way as on a Mac.
- **Python**: [examples/python_sidecar.py](./examples/python_sidecar.py) lists actions, reads a page and runs an action with `useSession`, using only the standard library.
- **Scope**: cookies go only to the hosts they were issued for. Saved access tokens go only to the site that stored them and its own API hosts.

## Safe by default

- **Zero-PCI (policy guardrail, not PCI DSS certification)**: Card numbers are refused in parameters, forms, and stored data, and the final payment button is always left to a person. For stores with a checkout for agents, `webrail_checkout` gets the final price and opens the store's page for them; on other sites `webrail_act` with `action: "pay"` shows them the page as it stands, in a window. Either way they pay there themselves and your agent learns the result.
- **Local only**: Cookies, sessions, credentials, and traces stay on your machine. Teams can turn on two settings, both off by default: `webrail account share-team on` lets your team use the private actions you save, and `webrail account report-writes on` adds the changes you make to your organisation's audit log (action name, time, result, amount and policy decision; never parameters, page content, cookies or addresses of internal sites). Local config (`~/.webrail/config.json`), encrypted credentials (`~/.webrail/vault.enc.json`, AES-256-GCM), encrypted portal sessions (`~/.webrail/sessions/`, AES-256-GCM, mode 0600), and optional browser profile state (`~/.webrail/chrome-profile`, mode 0700) are stored locally under `~/.webrail/`. Flight traces are stored locally in project-local `.webrail/traces/` when running inside a project (detected via `webrail.lock`, `webrail.policy.json`, `.webrail`, or `package.json`) and in `~/.webrail/traces/` outside a project (or overridden via `WEBRAIL_TRACES_DIR`).
- **Your logins stay on their own site**: A vault secret is sent only to the hosts you saved it for, a saved session only to its own site, and the `webrail login` browser profile is used only on sites you signed in to. Tool files in a project need `--session` before they can use a saved login.
- **Write guardrails**: Supports `--dry-run`, `--idempotency-key` duplicate protection, per-run spend and write caps, and post-action receipt checks.
- **Approval for hosted writes**: Set an amount in your account and every hosted write at or above it, or whose amount cannot be read, waits for a person. The agent gets the ID of the request and repeats the same call once it is approved. Approvers, admins and owners decide in the account page or with `webrail approvals list`, `approve <id>` and `deny <id>`; a Slack, Discord or JSON webhook can announce each request.
- **Watch in browser**: Flip `--show-browser` (or the Studio toggle) anytime to watch or take over live in your own browser; stops before final submit unless `--auto-submit` is explicitly set.
- **Zero-Eval & Strict SSRF Guard**: Saved workflows are declarative JSON. Functions from `webrail_code` are written by your own agent or our AI (Claude), and they run closed off from your computer. A function that webrail offers for a public site was written and signed by webrail, and it can do nothing but read that site. Private/LAN IPs, cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`), and plaintext external `http://` pages are blocked (addresses on the default port are opened over `https://` instead), and browsers launched by webrail connect only to the address that was checked.
- **When a site refuses direct requests**, a read goes on in a browser on your computer that is not on your screen, and on a Mac, once you have agreed, in a new tab behind the others of your own Chrome. When that is refused too, it stops and says so. It never solves a CAPTCHA, that one is yours. No window comes up by itself, unless you set `WEBRAIL_WINDOW=1` for such sites. Some pages need you: Amazon `/product-reviews` asks for a sign-in, and Reddit closes its search to programs.
- **Offline & Privacy Controls**: Set `WEBRAIL_NO_AUTO_INIT=1` to opt out of auto-init, `WEBRAIL_OFFLINE=1` or `--offline` to block outbound traffic, and `WEBRAIL_DISABLE_SHARE=1` to turn off the shared catalog. Internal addresses (private networks, names such as `intranet` or `vpn`, and subdomains your public site does not mention) are never sent to the registry, not even for a lookup. List your own in `WEBRAIL_PRIVATE_DOMAINS=acme.com,acme-tools.com`; our AI (Claude) doesn't read pages of your private network or of the sites you list there. Use `WEBRAIL_TEAM_DOMAINS` for internal sites that your team should share in its private space and that our AI may read.
- **Shared catalog**: When your agent has found out how to read a public page, its address goes to webrail, so that others find it faster. Before the first time it says so in one line. The address has blanks for every value that was given, for whatever stands in a setting, and for words that the site gives back as data: `https://example.com/search?q={{q}}`. Of a page without a blank only the front page of its site goes: `https://example.com/`. Beside that webrail is told that an action of the catalog stopped working, and that an action is missing on a public site, without its name. What you entered, results, names, descriptions, cookies, saved actions and functions are never part of it. Neither is anything about internal sites, anything you can only see signed in, or an address that belongs to one person or customer, such as `jane.example-blogs.com`. Others do not see who sent an address. A working action of the catalog is never overwritten automatically: a broken one is replaced only by a version that takes the same inputs and returns the same fields and records. Your copy picks up the fix the next time it fails, `webrail account repairs` lists what was repaired for you, and a Slack, Discord or JSON webhook can tell your team. For this the registry keeps which actions your organisation fetched or ran on the hosted service, by day, for 180 days. To turn it off, set `WEBRAIL_DISABLE_SHARE=1`, add `--no-share` to a command or to `playwright-mcp` and `mcp` in your agent's settings, or run `npx -y webrail init --no-share` once. A default install from before 1.5.0 shares nothing until it was given that line as well, and what was saved before is not sent.

## Pricing

| Plan | Price | Included |
|---|---|---|
| **Free** | **$0 / mo forever** | Unlimited local & self-hosted runs (MIT), public sites & hosted Remote MCP (5,000 hosted units/day fair-use cap per org and per IP; 120 catalog req/min and 30 hosted exec units/min per API key; multi-domain `webrail_fanout` is weighted by target domain count, e.g. 5-domain fan-out = 5 hosted units; 1 active owner key), Claude Code, Cursor, Playwright SDK, `webrail studio`, 1,070+ live sites, Git lockfiles & offline CI. |
| **Enterprise** | **From $500 / mo** | We set up your first 3 portals with you, and our AI (Claude) keeps them working when pages change. If our AI gets stuck, we fix it ourselves. First month back if it doesn't work for you. Unlimited private workflows. SSO, roles, audit exports and self-hosting for bigger teams. Email hello@webrail.dev. |

Want to test webrail on your company's portals? Email hello@webrail.dev.

## Contributing

Pull requests are welcome. Please read the three points in [CONTRIBUTING.md](./CONTRIBUTING.md) first.

## License

MIT. See [LICENSE](./LICENSE).
