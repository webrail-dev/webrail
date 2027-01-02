/**
 * Help texts of the command line. `main()` in `cli.ts` looks here before it runs anything, so asking
 * for help never touches the network, the disk or the terminal prompt. To add a command, add an entry
 * to `COMMANDS`; `tests/cli-help.test.ts` fails for a command without one.
 *
 * This file must not import anything.
 */

interface HelpSpec {
  usage: string[];
  /** What the command is for. */
  about: string[];
  /** Lines between the description and the options, for example a list of subcommands. */
  body?: string[];
  options?: ReadonlyArray<readonly [flag: string, meaning: string]>;
  notes?: string[];
  examples: string[];
}

function help(spec: HelpSpec): string {
  const options = [...(spec.options ?? []), ["-h, --help", "Show this help"] as const];
  const width = Math.min(30, Math.max(...options.map(([flag]) => flag.length)));
  return [
    `Usage: ${spec.usage.join("\n       ")}`,
    "",
    ...spec.about,
    ...(spec.body ? ["", ...spec.body] : []),
    "",
    "Options:",
    ...options.flatMap(([flag, meaning]) =>
      flag.length > width
        ? [`  ${flag}`, `  ${" ".repeat(width)}  ${meaning}`]
        : [`  ${flag.padEnd(width)}  ${meaning}`],
    ),
    ...(spec.notes ? ["", ...spec.notes] : []),
    "",
    spec.examples.length === 1 ? "Example:" : "Examples:",
    ...spec.examples.map((line) => `  ${line}`),
  ].join("\n");
}

const JSON_OPTIONS = [
  ["--json", "Print the result as JSON"],
  ["--pretty", "Same as --json"],
] as const;
const OFFLINE = ["--offline", "Make no network calls"] as const;
const NO_SHARE = ["--no-share", "Keep what webrail learns about public sites on this computer"] as const;
const QUIET = ["--quiet", "Leave out the trace and next-step lines"] as const;
const DEBUG = ["--debug", "Print more detail when something fails"] as const;
const PROFILE = ["--profile <name>", "Saved sign-in to use when you have several (default: default)"] as const;

/** What `--llm` needs. Also printed when `compile` or `learn` fails without it. */
export const LLM_KEYS =
  "ANTHROPIC_API_KEY, OPENAI_API_KEY or GEMINI_API_KEY";
const LLM_NOTES = [
  "--llm uses your own key and is off by default. It reads one of these variables:",
  `  ${LLM_KEYS}`,
  "  WEBRAIL_LLM_PROVIDER=anthropic|openai|gemini with WEBRAIL_LLM_API_KEY, to choose one yourself",
  "  WEBRAIL_LLM_MODEL, to choose the model",
  "Page text goes to that provider after cookies, tokens, emails and phone numbers are removed.",
  "WEBRAIL_ALLOW_LLM_SYNTHESIS=true turns --llm on for every command.",
];

export const WRAP_HELP = help({
  usage: ["webrail wrap <script.mjs|script.py> [options] [-- arguments of the script]", "webrail wrap [options] -- <command that starts a Python script>"],
  about: [
    "Run a Playwright script that you have already, as it is, and add what it lacks:",
    "- it is signed in where you are signed in with `webrail login <url>`",
    "- an empty result, or one that lacks a field of the good runs, counts as a failure (exit code 3)",
    "- when the page has changed, a coding agent on this computer can correct the script, in 30 lines at most.",
    "  It is kept only when it was tried and somebody who has not written it finds it right. The old script stays.",
    "- if the script had sent something before it failed, the agent checks on the site whether the job was done.",
    "  It runs again only if none of it was. If the agent can't tell, you get the corrected script next to the old one",
  ],
  options: [
    ["--site <url>", "The site to be signed in to, when the script does not name it"],
    ["--agent codex|claude", "The coding agent that may correct the script. Connect yours once with webrail agent to leave this out"],
    ["--reads-only", "The script changes nothing, although it sends searches like a change"],
    ["--no-repair", "Only look, correct nothing"],
    ["--no-share", "Do not share the address of a public site that the script has read"],
    ["--use-corrected", "Put the corrected script that lies beside it in its place, keep the old one, and run it"],
    ["--status", "Show what is known about the script"],
  ],
  notes: [
    "What the script prints goes to standard output, everything else to standard error. What you pass to the",
    "script and what it prints stay on this computer, unless the script has to be corrected. Whoever corrects it is",
    "shown the script, the page and the results of earlier runs.",
  ],
  examples: ["webrail wrap bills.mjs --agent codex -- 2026-11", "webrail wrap bills.py -- 2026-11", "webrail wrap --agent codex -- uv run bills.py 2026-11"],
});

export const READ_HELP = help({
  usage: ["webrail read <url> [options]"],
  about: [
    "Read any public page as short, structured text over direct HTTPS, without a browser.",
    "A PDF, image or ZIP is recognized and can be saved with --out.",
  ],
  options: [
    ["--max-items <n>", "Most items to return (1-200)"],
    ["--max-text <n>", "Most characters of main text (0-20000)"],
    ["--out <path>", "Save a binary file to this file or folder"],
    ["--download-dir <dir>", "Save a binary file here under its own name"],
    ["--max-bytes <n>", "Largest file to save, in bytes (default: 25 MiB)"],
    ["--timeout <ms>", "Request timeout (500-20000, default: 8000)"],
    ...JSON_OPTIONS,
    QUIET,
    OFFLINE,
  ],
  examples: [
    "webrail read https://en.wikipedia.org/wiki/HTTP",
    "webrail read https://en.wikipedia.org/wiki/HTTP --json --max-items 5",
  ],
});

export const DOWNLOAD_HELP = help({
  usage: ["webrail download <url> [options]"],
  about: [
    "Save a PDF, image, CSV or ZIP to disk without a browser.",
    "Checks the file type, prints a SHA-256, and fails if the site returns a login page instead.",
  ],
  options: [
    ["--out <path>", "File or folder to write"],
    ["--dir <dir>", "Folder to write to, using the file's own name (also --download-dir)"],
    ["--expect <mime>", "Allowed types, for example application/pdf,image/png"],
    ["--max-bytes <n>", "Largest file, in bytes (default: 25 MiB, up to 100 MiB)"],
    ["--timeout <ms>", "Request timeout (500-60000, default: 15000)"],
    ["--session [profile]", "Use the sign-in saved for this site"],
    ["--no-auto-recover", "Do not sign in again when the session has ended"],
    ...JSON_OPTIONS,
    QUIET,
    OFFLINE,
  ],
  examples: [
    "webrail download https://example.com/report.pdf --out ./report.pdf --expect application/pdf",
    "webrail download https://app.example.com/report.pdf --session --out ./report.pdf",
  ],
});

export const SCAN_HELP = help({
  usage: ["webrail scan <url> [options]"],
  about: ["Show the forms, feeds and possible actions on a public page, without opening a browser."],
  options: [
    ["--verify", "Try up to 3 of the read actions it found"],
    ["--save", "Keep the actions it found, so `webrail run` can use them"],
    ["--max-scripts <n>", "Most scripts of the site to look at (0-8, default: 5)"],
    ["--timeout <ms>", "Time limit for the whole scan (1500-15000, default: 5500)"],
    ...JSON_OPTIONS,
    QUIET,
    OFFLINE,
  ],
  examples: [
    "webrail scan https://www.allbirds.com",
    "webrail scan https://www.allbirds.com --verify --save",
  ],
});

export const REPLAY_HELP = help({
  usage: ["webrail replay [traceId | --last] [options]"],
  about: [
    "Show a recorded run again without network calls or side effects.",
    "Checks that the record was not changed and that today's policy would still allow the run.",
  ],
  options: [
    ["--last", "Use the newest record (default when no traceId is given)"],
    ["--list", "List recent records instead"],
    ["--limit <n>", "Most records to list (1-200, default: 20)"],
    ["--policy <path>", "Policy file to check against"],
    ["--export-html <path>", "Write a standalone page to share (privacy-scrubbed, public read-only)"],
    ...JSON_OPTIONS,
  ],
  examples: ["webrail replay --last", "webrail replay --last --export-html ./replay.html"],
});

export const REPORT_HELP = help({
  usage: ["webrail report <url> [options]"],
  about: [
    "Grade how easily an AI agent can use a public page, from A+ to F.",
    "Compares the cost of a browser with direct HTTPS.",
  ],
  options: [
    ["--svg <path>", "Write the report card as an image, inside the current folder"],
    ["--no-scan", "Skip looking for actions"],
    ["--timeout <ms>", "Request timeout (500-20000, default: 8000)"],
    ...JSON_OPTIONS,
    QUIET,
    OFFLINE,
  ],
  examples: ["webrail report https://github.com", "webrail report https://github.com --svg ./report.svg"],
});

export const STATS_HELP = help({
  usage: ["webrail stats [options]"],
  about: ["Show the time and money webrail saved on this machine. Nothing is uploaded."],
  options: [
    ["--card", "Print a receipt you can share"],
    ["--svg <path>", "Write the receipt as an image, inside the current folder"],
    ["--reset", "Start counting from zero"],
    ...JSON_OPTIONS,
  ],
  examples: ["webrail stats --card"],
});

export const INIT_CI_HELP = help({
  usage: ["webrail init-ci [options]"],
  about: [
    "Add a GitHub Actions workflow that checks your saved actions on every pull request.",
    "The check runs offline and comments the result on the pull request.",
  ],
  options: [
    ["--out <path>", "File to write (default: .github/workflows/webrail-check.yml)"],
    ["--force", "Replace the file if it exists"],
    ["--json", "Accepted for scripts; the result is always JSON"],
  ],
  examples: ["webrail init-ci"],
});

export const PROMOTE_HELP = help({
  usage: ["webrail promote <traceId | domain/action> [options]"],
  about: [
    "Save an action in your project, so your team gets it through Git.",
    "Writes webrail.lock, .webrail/generated.d.ts and .webrail/tools/<name>.json.",
  ],
  options: [
    ["--name <slug>", "Name of the tool (small letters, digits, _ and -)"],
    ["--pin-mcp", "Also show it as its own tool in `webrail mcp` (up to 5)"],
    ["--with-ci", "Also write .github/workflows/webrail-check.yml"],
    ["--force-ci", "Replace that workflow if it exists"],
    ["--no-fixture", "Do not write a recorded answer for offline checks"],
    ["--share-public", "Offer the action to the shared catalog after safety checks"],
    ["--list", "List the tools saved in this project"],
    ...JSON_OPTIONS,
    OFFLINE,
  ],
  examples: [
    "webrail promote ridge.com/search_products --with-ci",
    "webrail promote ridge.com/search_products --pin-mcp",
  ],
});

export const TRUST_HELP = help({
  usage: ["webrail trust"],
  about: [
    "Agree to the actions that come with this folder (.webrail/tools).",
    "It shows what each one does, and asks once. Without it, none of them uses your sign-in, sends anything or takes the place of an action that you have saved.",
  ],
  notes: ["Actions that only read public pages run without it, and so do those that you put there yourself with `webrail promote`.", "In a CI workflow nobody can answer, so nothing is asked there."],
  examples: ["webrail trust"],
});

const POLICY_FILE = ["--policy <path>", "Policy file (default: webrail.policy.json)"] as const;

export const POLICY_HELP = help({
  usage: ["webrail policy <init | show | check> [options]"],
  about: ["Decide which sites and writes agents may use in this project (webrail.policy.json)."],
  body: [
    "Subcommands:",
    "  webrail policy init                          Create the policy file",
    "  webrail policy show                          Show the rules in effect",
    "  webrail policy check <domain> <read|write>   Ask whether an action would be allowed",
    "",
    "Run `webrail policy <subcommand> --help` for its options.",
  ],
  notes: ["Card numbers are always blocked, with or without a policy."],
  examples: ["webrail policy init", "webrail policy check example.com write --amount 50"],
});

const POLICY_INIT_HELP = help({
  usage: ["webrail policy init [options]"],
  about: ["Create webrail.policy.json with safe defaults."],
  options: [
    ["--out <path>", "File to write (default: webrail.policy.json)"],
    ["--audit", "Only record what would be blocked"],
    ["--force", "Replace the file if it exists"],
    ...JSON_OPTIONS,
  ],
  examples: ["webrail policy init"],
});

const POLICY_SHOW_HELP = help({
  usage: ["webrail policy show [options]"],
  about: ["Show the rules in effect in this folder."],
  options: [POLICY_FILE, ...JSON_OPTIONS],
  examples: ["webrail policy show"],
});

const POLICY_CHECK_HELP = help({
  usage: ["webrail policy check <domain> <read | write> [options]"],
  about: ["Ask whether an action would be allowed. Nothing is sent to the site."],
  options: [
    ["--amount <usd>", "Money the action would spend"],
    ["--idempotency-key <key>", "Key that prevents the same write twice"],
    ["--dry-run", "Check it as a preview"],
    ["--human-approved", "Check it as approved by a person"],
    ["--auto-submit", "Check it as submitted without a person looking"],
    POLICY_FILE,
    ...JSON_OPTIONS,
  ],
  notes: ["Exit code: 0 allowed, 2 a person must watch, 1 denied or failed."],
  examples: ["webrail policy check example.com write --amount 50 --idempotency-key order-123"],
});

export const STUDIO_HELP = help({
  usage: ["webrail studio [options]"],
  about: ["Open a local page with your sites, savings and repairs. Race a browser, inspect any URL and browse actions."],
  options: [
    ["--port <n>", "Port on this computer (default: 8788)"],
    ["--no-open", "Print the link without opening a browser window"],
    OFFLINE,
  ],
  examples: ["webrail studio"],
});

export const PLAYWRIGHT_MCP_HELP = help({
  usage: ["webrail playwright-mcp [options]"],
  about: [
    "Start the drop-in replacement for @playwright/mcp, for Claude Code and other MCP clients.",
    "Pages load over direct HTTPS first. A local browser opens only when a page needs one.",
    "What your agent does in the browser is saved as an action, so the next time needs no browser.",
  ],
  options: [
    ["--session [profile]", "Use sign-ins saved with `webrail login` or `webrail session import`"],
    ["--show-browser", "Always use a browser, in a window you can watch"],
    ["--browser-only", "Always use a browser"],
    ["--headless", "Keep the browser hidden (default)"],
    ["--cdp <url>", "Use a Chrome that is already open, for example http://127.0.0.1:9222"],
    NO_SHARE,
    OFFLINE,
  ],
  notes: [
    "Text your agent types is never part of a saved action, and a saved action that changes data is never",
    "run to test it. Set WEBRAIL_LEARN=off to save nothing.",
  ],
  examples: ["claude mcp add webrail -- npx -y webrail playwright-mcp"],
});

export const MCP_HELP = help({
  usage: ["webrail mcp [options]"],
  about: ["Start the webrail MCP server for Claude Code, Cursor, Codex and other MCP clients."],
  options: [NO_SHARE, OFFLINE, DEBUG],
  examples: ["claude mcp add webrail -- npx -y webrail mcp", "codex mcp add webrail -- npx -y webrail mcp"],
});

export const RUN_HELP = help({
  usage: ["webrail run <domain> <action> [--<input> <value> ...] [options]"],
  about: ["Run a saved action. Find actions and their inputs with `webrail discover`."],
  options: [
    ["--<input> <value>", "An input of the action, for example --query wallet"],
    ["--params '<json>'", "All inputs as one JSON object"],
    ["--limit <n>", "Most items to return (default: 5)"],
    ["--param-limit <n>", "Value for an action that has its own input named limit"],
    ["--session [profile]", "Use the sign-in saved for this site"],
    ["--no-auto-recover", "Do not sign in again when the session has ended"],
    ["--dry-run", "Show what a write would send, without sending it"],
    ["--idempotency-key <key>", "Never send the same write twice"],
    ["--max-writes <n>", "Stop when this many writes were sent today"],
    ["--show-browser", "Run in a browser window and stop before submit"],
    ["--auto-submit", "With --show-browser: submit without waiting for you"],
    ["--no-show-browser", "Ignore the saved \"watch in browser\" setting"],
    ["--cdp <url>", "Use a Chrome that is already open, for example http://127.0.0.1:9222"],
    ["--reuse-tab", "With --cdp: stay in the tab that is open"],
    ["--profile", "Use the browser profile saved by `webrail login`"],
    ["--out <path>", "File or folder for an action that downloads a file"],
    ["--download-dir <dir>", "Folder for an action that downloads a file"],
    ["--max-bytes <n>", "Largest download, in bytes (default: 25 MiB)"],
    ["--no-cache", "Do not reuse a recent answer"],
    ["--no-heal", "Do not repair the action when the site has changed"],
    ["--no-discover", "Do not look for a new action when none is saved"],
    ["--llm", "Let a language model help with a repair (needs a key, see `webrail compile --help`)"],
    ["--no-llm", "Never use a language model"],
    ["--no-share", "Keep what this run learns on this computer"],
    ["--force-direct", "Direct HTTPS only, even if a browser is preferred"],
    QUIET,
    DEBUG,
    OFFLINE,
  ],
  examples: [
    "webrail run ridge.com search_products --query wallet --limit 3",
    "webrail run app.example.com list_records --session",
  ],
});

export const DISCOVER_HELP = help({
  usage: ["webrail discover [options]"],
  about: ["Find saved actions, on this computer and in the shared catalog."],
  options: [
    ["--domain <domain>", "Only this site, for example github.com"],
    ["--intent <action>", "Only this action name, for example search_products"],
    ["--query <words>", "Search names and descriptions"],
    ["--limit <n>", "Most actions to show"],
    ["--all", "Print every line instead of a short summary"],
    ["--offline", "Search only this computer"],
  ],
  examples: ["webrail discover --domain github.com", "webrail discover --query \"job board\" --limit 10"],
});

export const DASHBOARD_HELP = help({
  usage: ["webrail dashboard [options]"],
  about: ["Open your account page: usage, private actions and team. Run `webrail init` once first."],
  options: [
    ["--tab <name>", "usage, private, writes or team"],
    ["--no-open", "Print the sign-in link without opening a browser. It works once"],
    ["--url <origin>", "Account site to open, if you host your own"],
    ["--json", "Print errors as JSON"],
  ],
  examples: ["webrail dashboard --tab private"],
});

export const DOCTOR_HELP = help({
  usage: ["webrail doctor [options]"],
  about: ["Check that this computer is ready: Node.js, browser, MCP clients, file permissions, project files."],
  options: [
    ["--policy <path>", "Check this policy file"],
    ["--lock <path>", "Check this webrail.lock"],
    ...JSON_OPTIONS,
    OFFLINE,
  ],
  examples: ["webrail doctor"],
});

export const INSTALL_BROWSER_HELP = help({
  usage: ["webrail install-browser"],
  about: [
    "Fetch the Chromium that webrail uses for pages that need a browser. It is not needed when Google Chrome is installed.",
    "It goes into the folder that all programs with Playwright share, and stays as it is when it is there already.",
  ],
  examples: ["webrail install-browser"],
});

export const COMPILE_HELP = help({
  usage: ["webrail compile <url> <action> [options]"],
  about: [
    "Save something you do on a site as an action, to run it again without a browser.",
    "Tries direct HTTPS first. If that is not enough, a browser window opens: do the task once,",
    "then close the tab. <action> is a name you choose, for example list_invoices.",
  ],
  options: [
    ["--actionKind <read|write>", "Set the kind yourself (default: guessed from the name)"],
    ["--private", "Keep the action private to you and your team"],
    ["--no-share", "Send nothing to the shared catalog or your team"],
    ["--search <words>", "Look up the site's own search and save it, so <url> can be the front page"],
    ["--example <json>", "What the page says and you want, e.g. '[{\"title\":\"Emma\"},{\"title\":\"Persuasion\"}]'"],
    ["--given <json>", "What it depends on, e.g. '{\"query\":\"emma\"}'"],
    ["--another <json>", "The same for another one, tried before it is saved, e.g. '{\"given\":{\"query\":\"persuasion\"},\"example\":[{\"title\":\"Persuasion\"}]}'"],
    ["--where <json>", "Where the values stand, e.g. '{\"entries\":\"li.item\",\"facts\":{\"title\":\"h3\"}}'"],
    ["--llm", "Let a language model find the data when the built-in rules cannot"],
    ["--no-llm", "Never use a language model"],
    ["--profile", "Use the sign-in saved by `webrail login <url>`. The action is private"],
    ["--browser", "Go straight to the browser"],
    ["--http-first", "Try direct HTTPS first, also with --cdp or --profile"],
    ["--headless", "Load the page in a hidden browser and do not wait for you"],
    ["--cdp <url>", "Use a Chrome that is already open. The action is private"],
    ["--reuse-tab", "With --cdp: stay in the tab that is open"],
    ["--timeout <ms>", "Time to wait for you in the browser (default: 120000)"],
    ["--no-lock", "Do not add the action to webrail.lock"],
    QUIET,
    DEBUG,
  ],
  notes: LLM_NOTES,
  examples: [
    "webrail compile https://books.toscrape.com/ list_books",
    "webrail compile https://app.example.com/invoices list_invoices --private --profile",
  ],
});

export const LEARN_HELP = help({
  usage: ["webrail learn <url> <action> [options]"],
  about: [
    "Save a read action from one page, without a window and without you clicking.",
    "Use `webrail compile` when the task needs clicks, a form or a sign-in.",
  ],
  options: [
    ["--queryParam <name>", "URL parameter that holds the search words"],
    ["--sample <words>", "Search words to test with"],
    ["--private", "Mark the action as private"],
    ["--llm", "Let a language model find the data when the built-in rules cannot"],
    ["--no-llm", "Never use a language model"],
  ],
  notes: LLM_NOTES,
  examples: [
    "webrail learn https://news.ycombinator.com/ frontpage_stories",
    "webrail learn \"https://hn.algolia.com/api/v1/search?query=browser\" search_stories --queryParam query --sample browser",
  ],
});

export const SNAPSHOT_HELP = help({
  usage: ["webrail snapshot <domain> <action> [--<input> <value> ...] [options]"],
  about: [
    "Run a read action once and record the answer, so `webrail check --offline` can test it later.",
    "Commit the recorded file with your code.",
  ],
  options: [
    ["--<input> <value>", "An input of the action"],
    ["--limit <n>", "Most items to record (default: 5)"],
    ["--fixtures <dir>", "Folder for recorded answers (default: .webrail/fixtures)"],
    ["--no-lock", "Do not add the action to webrail.lock"],
  ],
  examples: ["webrail snapshot github.com trending_repositories"],
});

const CHECK_HELP = help({
  usage: ["webrail check [options]"],
  about: ["Check that the actions in webrail.lock still match what your code expects. Exit code 1 if not."],
  options: [
    ["--offline", "Test with recorded answers. No network calls"],
    ["--live", "Also run up to 5 of the read actions on the real sites"],
    ["--lock <path>", "Lockfile (default: webrail.lock)"],
    ["--fixtures <dir>", "Folder with recorded answers (default: .webrail/fixtures)"],
    ["--format <markdown|json>", "Report format for a pull request comment or a script"],
    ...JSON_OPTIONS,
  ],
  examples: ["webrail check --offline", "webrail check --live"],
});

const CODEGEN_HELP = help({
  usage: ["webrail codegen [options]"],
  about: ["Write webrail.lock and TypeScript types for the actions you use."],
  options: [
    ["--domains <a,b>", "Only these sites (default: every action on this computer)"],
    ["--intent <action>", "Only this action name"],
    ["--remote", "Also fetch from the shared catalog when no site is named"],
    ["--lock <path>", "Lockfile (default: webrail.lock)"],
    ["--out <path>", "Types file (default: .webrail/generated.d.ts)"],
    OFFLINE,
  ],
  examples: ["webrail codegen --domains github.com,ridge.com"],
});

const COMMERCE_SEARCH_HELP = help({
  usage: ["webrail commerce search <words> [options]"],
  about: ["Search products in many stores at once and get one list. Always prints JSON."],
  options: [
    ["--domains <a,b>", "Stores to search, up to 50 (default: a short built-in list)"],
    ["--maxPrice <n>", "Leave out products above this price"],
    ["--sortBy price_asc", "Cheapest first (default: best match first)"],
    ["--budgetMs <ms>", "Time limit for the whole search (default: 2500)"],
    OFFLINE,
  ],
  examples: ["webrail commerce search wallet --domains ridge.com,bellroy.com --maxPrice 150 --sortBy price_asc"],
});

const COMMERCE_HELP = help({
  usage: ["webrail commerce search <words> [options]"],
  about: ["Search products in many stores at once."],
  body: ["Run `webrail commerce search --help` for its options."],
  notes: ["Product details, cart and checkout links are in the SDK: commerce.getProduct, addToCart, checkoutHandoff."],
  examples: ["webrail commerce search wallet --domains ridge.com,bellroy.com"],
});

const JOBS_SEARCH_HELP = help({
  usage: ["webrail jobs search [words] [options]"],
  about: ["Search the job boards of many companies at once and get one list. Always prints JSON."],
  options: [
    ["--domains <a,b>", "Companies to search, up to 50 (default: a short built-in list)"],
    ["--remote", "Only remote jobs"],
    ["--budgetMs <ms>", "Time limit for the whole search (default: 2500)"],
    OFFLINE,
  ],
  examples: ["webrail jobs search engineer --domains stripe.com,linear.app --remote"],
});

const JOBS_HELP = help({
  usage: ["webrail jobs search [words] [options]"],
  about: ["Search the job boards of many companies at once."],
  body: ["Run `webrail jobs search --help` for its options."],
  examples: ["webrail jobs search engineer --domains stripe.com,linear.app"],
});

const INIT_HELP = help({
  usage: ["webrail init [client] [options]"],
  about: [
    "Set up webrail: get a free key for the shared catalog and connect your MCP clients.",
    "<client> is claude-code, codex, cursor, claude-desktop or none (default: every client it finds).",
  ],
  options: [
    ["--key <apiKey>", "Use a key you already have, for example your team's"],
    ["--registry <url>", "Use your own registry server"],
    ["--email <address>", "Email for the account"],
    ["--label <text>", "Name of the new key"],
    ["--force", "Get a new key even if one is saved"],
    ["--no-install", "Do not change any MCP client"],
    ["--write", "Add every action on this computer to webrail.lock"],
    ["--no-lock", "Do not write webrail.lock"],
    ["--no-share", "Turn off the shared catalog on this computer, also later"],
    ["--offline", "Set up without a key"],
  ],
  notes: [
    "Writes ~/.webrail/config.json and the settings of the clients it connects. In a folder with a",
    "package.json it also writes webrail.lock and .webrail/generated.d.ts.",
  ],
  examples: ["webrail init", "webrail init cursor", "webrail init none --key <your team's key>"],
});

const SERVE_HELP = help({
  usage: ["webrail serve [options]"],
  about: [
    "Start a small HTTP server on this computer, so Python, Go or Java can read pages and run actions.",
    "Only programs on this computer can reach it. Prints the address and a token.",
  ],
  options: [
    ["--port <n>", "Port (default: 8787, 0 picks a free one)"],
    ["--host <address>", "127.0.0.1 or ::1 (default: 127.0.0.1)"],
    ["--token-file <path>", "Read the token from a file"],
    ["--token <secret>", "Set the token. WEBRAIL_SIDECAR_TOKEN keeps it out of the process list"],
    ["--no-auth", "No token. Any program on this computer can then use your sign-ins"],
    ["--max-concurrent <n>", "Most runs at the same time (default: 16)"],
    ["--registry-dir <dir>", "Folder with saved actions"],
    ["--vault <path>", "Vault file"],
    ["--org-id <id>", "Team whose private actions may run"],
    ["--allow-client-tenant-scope", "Let each request name its own tenant"],
    ["--allow-cdp", "Let requests use a Chrome that is already open"],
    OFFLINE,
  ],
  examples: [
    "webrail serve --port 8787",
    "curl -H \"Authorization: Bearer <token>\" \"http://127.0.0.1:8787/v1/discover?domain=ridge.com\"",
  ],
});

const LOGIN_HELP = help({
  usage: ["webrail login [url] [options]"],
  about: [
    "Sign in to a site once in a local browser window. Close the window when you are done.",
    "Later runs use that sign-in with --session. It stays on this computer, encrypted.",
    "webrail learns how the site keeps you signed in, and looks after the sign-in from then on.",
    "For that it remembers which buttons you press and which fields you fill in, on this computer only. It does not record what you type, except with --save-password.",
    "Agents may use a sign-in only on sites you signed in to this way. Run it once per site.",
  ],
  options: [
    ["--profile <name>", "Name for this sign-in, when you have several accounts (default: default)"],
    ["--save-password", "Also save what you type, so webrail can sign in again when the site ends the session"],
    ["--add-passkey", "Create a passkey for webrail: sign in, then add one in the site's security settings"],
    ["--no-stay-signed-in", 'Do not tick "stay signed in" and "trust this device" for you'],
    ["--status", "Show whether a sign-in is saved, without opening a browser"],
    ["--force", "Open the window even when CI=true is set"],
    ...JSON_OPTIONS,
  ],
  examples: ["webrail login https://app.example.com", "webrail run app.example.com list_records --session"],
});

const RESUME_HELP = help({
  usage: ["webrail resume [id] [options]"],
  about: [
    "Finish a sign-in or human check that stopped your agent, in a local browser window.",
    "Without an id it opens the newest one.",
  ],
  options: [
    ["--profile <name>", "Save the sign-in under this name"],
    ["--force", "Open the window even when CI=true is set"],
    ...JSON_OPTIONS,
  ],
  examples: ["webrail resume"],
});

const LOGOUT_HELP = help({
  usage: ["webrail logout [--json]"],
  about: [
    "Sign out of every site on this computer: deletes the browser profiles, all saved sessions, and the",
    "passwords and passkeys that `webrail login` saved. Secrets you stored with `webrail vault set` stay.",
  ],
  options: [["--json", "Accepted for scripts; the result is always JSON"]],
  examples: ["webrail logout", "webrail session delete app.example.com    (one site only)"],
});

export const CHROME_HELP = help({
  usage: ["webrail chrome [on [site] | off | status] [--json]"],
  about: ["Read sites that block webrail in a new tab of the Chrome you use every day. It asks you before the first page. Mac only."],
  body: [
    "  webrail chrome on         Turn it on again. Only a person at a terminal can do that",
    "  webrail chrome on <site>  Also for a site that refuses and does not say why",
    "  webrail chrome off        Never use your Chrome. Some features may be limited",
    "  webrail chrome status     Whether it is on (the default)",
  ],
  options: [["--json", "Print the result as JSON"]],
  notes: ["The page is read signed in as you, and the agent that asked gets what it says.", "Some sites can only be read this way. They do not work while it is off."],
  examples: ["webrail chrome on", "webrail chrome on shop.example.com", "webrail chrome off"],
});

export const CODES_HELP = help({
  usage: ["webrail codes [on | off | allow <site> <sender>] [--json]"],
  about: ["Let webrail take the sign-in codes that sites send by mail out of your mailbox. Off until you turn it on."],
  body: [
    "  webrail codes                         Whether it is on, and each time it was used",
    "  webrail codes on                      Turn it on and sign in to your mailbox. Only a person at a terminal can do that",
    "  webrail codes off                     Sign out of the mailbox on this computer and forget it",
    "  webrail codes allow <site> <sender>   Also take codes for <site> from another domain that it writes from",
  ],
  options: [["--json", "Print the result as JSON"]],
  notes: [
    "The mailbox is opened only while a site is asking for a code, and only on this computer.",
    "A new message is opened only when it seems to come from that site, which marks it as read.",
    "No mail and no code goes to your agent, to an AI, or to webrail's server.",
  ],
  examples: ["webrail codes on", "webrail codes", "webrail codes allow example.com examplemail.com"],
});

export const AGENT_HELP = help({
  usage: ["webrail agent [codex | claude | status | off] [--json]"],
  about: ["Connect your own Codex or Claude Code once, so it can fix what breaks when no agent is running."],
  body: [
    "  webrail agent           Connect whichever one is on this computer",
    "  webrail agent codex     Connect Codex. It uses the account you signed in to with `codex login`",
    "  webrail agent claude    Connect Claude Code. It uses your Anthropic API key, which is kept in the vault on this computer",
    "  webrail agent status    Show which one is connected",
    "  webrail agent off       Disconnect it",
  ],
  options: [["--json", "Print the result as JSON"]],
  notes: [
    "While you work with an agent, that agent fixes things. The connected one is only asked when a script runs on its own.",
    "If a fix doesn't work, webrail waits a day before it asks again, then two, then four.",
  ],
  examples: ["webrail agent", "webrail agent claude", "webrail agent off"],
});

export const ANSWER_HELP = help({
  usage: ['webrail answer <site> <action> <id> yes|no [--words "…"] [--beside]', 'webrail answer <site> <action> <id> --press "…" [--any-number]'],
  about: ["Answer once what webrail asked. It is remembered with the action."],
  body: [
    "  A run asks when a page shows something that it never showed when the action worked:",
    "    after the last press   Did it work? yes or no, and the words on the page that say so",
    "    a box over the page    What to press on it, or yes to go on without answering it",
    "    a button that is gone  Which one it is now, or no when it is not needed any more",
    "    a page after sign-in   The button that goes on to the site. Its id is sign-in",
  ],
  options: [["--words", "The words on the page that say so, without names"], ["--beside", "What is new is only shown beside it and changes each time, such as suggestions"], ["--press", "What to press"], ["--any-number", "Only a number in the button or the box changes"], ["--json", "Print the result as JSON"]],
  notes: ["After an answer about a result nothing is sent."],
  examples: ['webrail answer shop.example.com add_to_cart q_1a2b3c4d5e yes --words "Added to your cart"', 'webrail answer shop.example.com add_to_cart q_1a2b3c4d5e --press "Reject all"'],
});

export const WATCH_HELP = help({
  usage: ["webrail watch <site> <action> [--<input> <value>] [options]", "webrail watch [list | check | remove <id> | background <on|off|status>]"],
  about: ["Check a site again and again and hear about what is different: a lower price, back in stock, a new entry, another status."],
  body: [
    "  webrail watch                  What is watched, and when it was last checked",
    "  webrail watch check [id]       Check now and print the differences (--daemon: keep checking)",
    "  webrail watch remove <id>      Stop watching",
    "  webrail watch background on    Check whenever you are logged in to this computer",
  ],
  options: [
    ["--every <time>", "How often: 30m, 1h, 1d (default: 1h, at least 5m)"],
    ["--on <kinds>", "Only these: new, gone, price, price-drop, stock, back-in-stock, changed"],
    ["--below <price>", "Only prices at or under this"],
    ["--session [name]", "Use the saved sign-in of the site"],
    ["--webhook <url>", "Send it to Slack, Discord or your own address as well"],
    ["--no-desktop", "No message on this computer (the default when there is a webhook)"],
    ["--params <json>", "The inputs of the action as JSON"],
    ...JSON_OPTIONS,
  ],
  notes: ["What was seen stays on this computer, encrypted. A site that does not answer is never reported as empty."],
  examples: [
    'webrail watch allbirds.com search_products --query "wool runner" --on price-drop,back-in-stock',
    "webrail watch app.example.com list_invoices --session --every 1d --on new,changed",
  ],
});

export const SITES_HELP = help({
  usage: ["webrail sites [domain] [options]", "webrail sites check [domain] [options]"],
  about: ["See whether the sites you use still work, and repair the ones whose page changed."],
  body: [
    "  webrail sites                  The actions you used in the last 30 days and their state",
    "  webrail sites check            Run each one now; repair what changed",
    "  webrail sites check <domain>   Only this site",
  ],
  options: [["--json", "Print the result as JSON"], OFFLINE],
  notes: [
    "While `webrail mcp` or `webrail playwright-mcp` is open, each site is checked by itself:",
    "once a day, or every 4 hours when its list changes completely within a day (news).",
    "Checks run on this machine, use no AI, and never run an action that changes data.",
    "Turn them off with WEBRAIL_SITE_CHECKS=off.",
  ],
  examples: ["webrail sites", "webrail sites check"],
});

export const SESSION_HELP = help({
  usage: ["webrail session <subcommand> [options]"],
  about: ["Look after saved sign-ins: keep them alive, sign in again by itself, get told when it cannot."],
  body: [
    "Subcommands:",
    "  webrail session list                   List saved sign-ins",
    "  webrail session status <domain>        Show the state of one and when it ends",
    "  webrail session import <domain>        Take a sign-in from a Playwright storageState file",
    "  webrail session configure <domain>     Set up keepalive, automatic sign-in and alerts",
    "  webrail session keepalive <domain>     Visit the site so the sign-in does not end",
    "  webrail session learn <domain>         Learn how the site keeps you signed in",
    "  webrail session forget <domain>        Forget how you signed in, and stay signed in",
    "  webrail session autostart <on|off>     Keep sign-ins alive while no agent is running",
    "  webrail session recover <domain>       Sign in again now",
    "  webrail session totp                   Print a one-time code",
    "  webrail session delete <domain>        Delete one sign-in",
    "",
    "Run `webrail session <subcommand> --help` for its options.",
  ],
  notes: [
    "Sessions are encrypted files in ~/.webrail/sessions. The key is in the login keychain on a Mac",
    "(WEBRAIL_KEYCHAIN=off keeps it in a file), and next to them elsewhere. On a server, set",
    "WEBRAIL_SESSION_PASSPHRASE before the first sign-in to use your own passphrase and no key file.",
  ],
  examples: ["webrail session list", "webrail session status app.example.com"],
});

const SESSION_LIST_HELP = help({
  usage: ["webrail session list [options]"],
  about: ["List the sign-ins saved on this computer."],
  options: [...JSON_OPTIONS],
  examples: ["webrail session list"],
});

const SESSION_STATUS_HELP = help({
  usage: ["webrail session status <domain> [options]"],
  about: ["Show the last known state of a saved sign-in, when it ends and what is set up. Does not call the site."],
  options: [PROFILE, ...JSON_OPTIONS],
  examples: ["webrail session status app.example.com"],
});

const SESSION_IMPORT_HELP = help({
  usage: ["webrail session import <domain> --from <storageState.json> [options]"],
  about: ["Save the sign-in from a Playwright storageState file."],
  options: [["--from <path>", "File written by Playwright's context.storageState()"], PROFILE, ...JSON_OPTIONS],
  examples: ["webrail session import app.example.com --from ./storageState.json"],
});

const SESSION_CONFIGURE_HELP = help({
  usage: ["webrail session configure <domain> [options]"],
  about: ["Set up how a sign-in is kept alive, renewed and reported. Only what you name is changed."],
  body: [
    "Keep it alive:",
    "  --keepalive-url <url>         Page to visit. Best is one that returns 401 when signed out",
    "  --keepalive-interval <sec>    Seconds between visits (10-86400, default: 600)",
    "  --keepalive-method <method>   GET, HEAD or POST (default: GET)",
    "  --keepalive-expect <text>     Text on that page that only signed-in users see",
    "",
    "Renew it from a company sign-in (SSO):",
    "  --sso-parent <domain>         Site whose saved sign-in opens this one",
    "  --sso-parent-profile <name>   Name of that sign-in (default: default)",
    "  --sso-jump-url <url>          Page that signs you in here when you are signed in there",
    "",
    "Sign in again with a stored password (store it first with `webrail vault set`):",
    "  --reauth-strategy <mode>      http_form, http_json or browser_form",
    "  --login-url <url>             Sign-in page",
    "  --vault-profile <name>        Use the vault entries <name>.username and <name>.password",
    "  --username-ref, --password-ref <ref>   Name the two entries yourself",
    "  --totp-vault-field <field>    Entry with the one-time code secret, as <name>.<field>",
    "  --totp-ref <ref>              Name that entry yourself",
    "",
    "Only when the sign-in form is not found automatically:",
    "  --username-selector, --password-selector, --totp-selector, --submit-selector <css>",
    "  --post-login-selector <css>   Something that is on the page only after signing in",
    "  --username-field, --password-field, --totp-field, --csrf-field <name>   Request fields",
    "  --csrf-selector <css>         Hidden field with the form token",
    "",
    "When the service has a second address of its own, such as my.example.com beside example.app:",
    "  --also <address>              Saved functions of this site may use your sign-in there too",
    "",
    "Tell a person when it needs one:",
    "  --webhook-url <url>           Address to call. No secrets are sent",
    "  --webhook-format <format>     slack, discord or generic (default: generic)",
  ],
  options: [PROFILE, ...JSON_OPTIONS],
  examples: [
    "webrail vault set app_portal.username --host app.example.com",
    "webrail vault set app_portal.password --host app.example.com",
    "webrail session configure app.example.com --reauth-strategy browser_form \\",
    "  --login-url https://app.example.com/login --vault-profile app_portal",
  ],
});

const SESSION_KEEPALIVE_HELP = help({
  usage: ["webrail session keepalive <domain | --all> [options]"],
  about: [
    "Visit the site with the saved sign-in, so it does not end from lack of use.",
    "This happens by itself while `webrail mcp` or `webrail playwright-mcp --session` is running.",
  ],
  options: [
    ["--all", "Every saved sign-in, each at the pace its site needs"],
    ["--daemon", "Keep running and visit again at every interval"],
    ["--interval <sec>", "Seconds between visits (default: the configured one, or 600)"],
    ["--timeout <ms>", "Request timeout"],
    ["--no-auto-recover", "Do not sign in again when the session has ended"],
    PROFILE,
    ...JSON_OPTIONS,
    OFFLINE,
  ],
  examples: ["webrail session keepalive app.example.com --daemon", "webrail session keepalive --all --daemon"],
});

const SESSION_LEARN_HELP = help({
  usage: ["webrail session learn <domain> [options]"],
  about: [
    "Open the site once in the background and learn how to keep this sign-in.",
    "`webrail login` does this by itself. Use it for imported sign-ins.",
  ],
  options: [["--url <page>", "Page to open (default: the site's first page)"], PROFILE, ...JSON_OPTIONS],
  examples: ["webrail session learn app.example.com"],
});

const SESSION_FORGET_HELP = help({
  usage: ["webrail session forget <domain> [options]"],
  about: [
    "Forget how you signed in to a site: the button, the company sign-in, which account you use there, and the",
    "buttons you pressed on the way. A password or passkey you saved for it is not used any more. You stay",
    "signed in. When the site ends the session, you are asked.",
  ],
  options: [PROFILE, ...JSON_OPTIONS],
  examples: ["webrail session forget app.example.com"],
});

const SESSION_AUTOSTART_HELP = help({
  usage: ["webrail session autostart <on | off | status> [options]"],
  about: [
    "Keep saved sign-ins alive in the background whenever you are logged in to this computer.",
    "Without it they are kept while an agent is running. Works on macOS, Windows and Linux.",
  ],
  options: [...JSON_OPTIONS],
  examples: ["webrail session autostart on", "webrail session autostart status"],
});

const SESSION_RECOVER_HELP = help({
  usage: ["webrail session recover <domain> [options]"],
  about: ["Sign in again now, the way `webrail session configure` was set up."],
  options: [
    ["--force", "Try even during the pause after failed sign-ins"],
    ["--timeout <ms>", "Time limit"],
    ["--webhook-url <url>", "Address to call if a person is needed"],
    PROFILE,
    ...JSON_OPTIONS,
    OFFLINE,
  ],
  examples: ["webrail session recover app.example.com"],
});

const SESSION_TOTP_HELP = help({
  usage: [
    "webrail session totp --vault-ref <ref> [options]",
    "webrail session totp --stdin [options]",
    "webrail session totp <secret | otpauth-uri> [options]",
  ],
  about: ["Print the current one-time code for a secret, to test it before you use it for sign-in."],
  options: [
    ["--vault-ref <ref>", "Read the secret from the vault"],
    ["--stdin", "Read the secret from a pipe"],
    ...JSON_OPTIONS,
  ],
  notes: ["A secret typed as an argument stays in your shell history."],
  examples: ["webrail session totp --vault-ref app_portal.totp"],
});

const SESSION_DELETE_HELP = help({
  usage: ["webrail session delete <domain> [options]"],
  about: ["Delete one saved sign-in. `webrail logout` deletes all of them."],
  options: [PROFILE, ...JSON_OPTIONS],
  examples: ["webrail session delete app.example.com"],
});

export const VAULT_HELP = help({
  usage: ["webrail vault <set | list | delete> [options]"],
  about: ["Store passwords and one-time code secrets for automatic sign-in, encrypted on this computer."],
  body: [
    "Subcommands:",
    "  webrail vault set <ref> --host <domain>   Store a secret. Asks for it, hidden",
    "  webrail vault list                        List names, never values",
    "  webrail vault delete <ref>                Delete a secret",
    "",
    "Run `webrail vault <subcommand> --help` for its options.",
  ],
  notes: [
    "The file is ~/.webrail/vault.enc.json. The key is in the login keychain on a Mac",
    "(WEBRAIL_KEYCHAIN=off keeps it in a file), and next to it elsewhere. On a server, set",
    "WEBRAIL_VAULT_PASSPHRASE before the first secret to use your own passphrase and no key file.",
    "It also covers sessions when WEBRAIL_SESSION_PASSPHRASE is not set.",
  ],
  examples: ["webrail vault set app_portal.password --host app.example.com", "webrail vault list"],
});

const VAULT_SET_HELP = help({
  usage: [
    "webrail vault set <ref> --host <domain>[,<domain>]",
    "webrail vault set <ref> --host <domain> --stdin",
  ],
  about: [
    "Store a secret under a name. Asks for the value without showing it.",
    "For `webrail session configure --vault-profile app`, use the names app.username and app.password.",
  ],
  options: [
    ["--host <domain>", "Sites that may receive the secret (required). Separate several with commas"],
    ["--stdin", "Read the value from a pipe"],
  ],
  notes: ["Without a terminal, WEBRAIL_VAULT_VALUE can hold the value."],
  examples: [
    "webrail vault set app_portal.password --host app.example.com",
    "webrail vault set app_portal.password --host app.example.com --stdin < ./password.txt",
  ],
});

const VAULT_LIST_HELP = help({
  usage: ["webrail vault list"],
  about: ["List the stored names. Values are never shown."],
  examples: ["webrail vault list"],
});

const VAULT_DELETE_HELP = help({
  usage: ["webrail vault delete <ref>"],
  about: ["Delete one stored secret."],
  examples: ["webrail vault delete app_portal.password"],
});

const WHOAMI_HELP = help({
  usage: ["webrail whoami"],
  about: ["Show the key saved on this computer, its plan, its use and what you shared. Prints JSON."],
  examples: ["webrail whoami"],
});

const UPGRADE_HELP = help({
  usage: ["webrail upgrade"],
  about: ["Show what companies get on top of the free version, and how to ask for it."],
  examples: ["webrail upgrade"],
});

export const APPROVALS_HELP = help({
  usage: ["webrail approvals [list | approve <id> | deny <id>] [options]"],
  about: [
    "Decide on writes that wait for a person. A hosted write at or above your organisation's approval",
    "limit, or one whose amount cannot be read, is not sent until an approver, admin or owner approves it.",
    "An approval covers one exact request, once, for 15 minutes.",
  ],
  body: [
    "  webrail approvals list            Show requests that wait (default)",
    "  webrail approvals approve <id>    Allow this one write",
    "  webrail approvals deny <id>       Refuse it",
  ],
  options: [
    ["--all", "list: also show requests that were already decided"],
    ["--yes", "approve: do not ask for confirmation (required without a terminal)"],
    ["--json", "Print the result as JSON"],
  ],
  notes: [
    "Set the limit and a Slack or Discord webhook with `webrail dashboard --tab team`.",
    "Give agents a member key: nobody below admin can approve what their own key asked for.",
  ],
  examples: ["webrail approvals list", "webrail approvals approve <id>"],
});

export const REPAIRS_HELP = help({
  usage: ["webrail account repairs [options]"],
  about: [
    "List shared actions you use that stopped working and were repaired for you: what changed on the",
    "site, when, and whether the copy on this machine has the fix. A copy picks the fix up by itself the",
    "next time it fails. An action counts as used when your organisation ran it on the hosted service or",
    "fetched it from the catalog in the last 180 days.",
  ],
  options: [
    ["--days <n>", "How far back to look (1-180, default: 30)"],
    ["--webhook <url|off>", "Tell this Slack, Discord or JSON webhook about each repair (owners and admins)"],
    ["--json", "Print the result as JSON"],
  ],
  examples: ["webrail account repairs", "webrail account repairs --webhook https://hooks.slack.com/services/..."],
});

export const REPORT_WRITES_HELP = help({
  usage: ["webrail account report-writes [on | off | status] [--json]"],
  about: [
    "Writes that run on this machine stay on this machine. Turn this on to add them to the audit log",
    "of the account you are connected to, next to its hosted writes. It is off until you turn it on.",
  ],
  options: [["--json", "Print the result as JSON"]],
  notes: [
    "A report holds: action name, time, result, amount and policy decision.",
    "It never holds parameters, page content, cookies or web addresses. A write on an internal site is",
    "reported without the site's name. List internal sites your organisation may name in its own log in",
    "WEBRAIL_TEAM_DOMAINS. The setting is `reportWrites` in ~/.webrail/config.json.",
  ],
  examples: ["webrail account report-writes on"],
});

export const SHARE_TEAM_HELP = help({
  usage: ["webrail account share-team [on | off | status] [--json]"],
  about: [
    "Private actions, such as those of sites you sign in to, stay on this computer. Turn this on to keep them in",
    "your team's own space as well, so that everybody in the team can run them. It is off until you turn it on.",
  ],
  options: [["--json", "Print the result as JSON"]],
  notes: [
    "Kept there: the site, the requests and the rules for reading the answers. Cookies, passwords and results stay",
    "on this computer. A team space is part of the company plan. Only a person can turn it on, in a terminal.",
  ],
  examples: ["webrail account share-team on"],
});

export const SHARE_SIGNED_IN_HELP = help({
  usage: ["webrail account share-signed-in [on | off | status] [--json]", "webrail account share-signed-in preview <site> <action>"],
  about: [
    "Actions on sites you sign in to stay on this machine. Turn this on to help each other: when five",
    "independent companies have the very same action, others get it ready-made after they sign in.",
    "It is off until you turn it on, and nobody is asked which sites you sign in to before that.",
  ],
  options: [["--json", "Print the result as JSON"]],
  notes: [
    "First only a fingerprint is sent, which nobody can read. The bare request behind it follows only when",
    "five companies sent the same fingerprint, so what only your company has never leaves this machine.",
    "It holds no values, cookies, names or answers: `preview` shows it. Sites of banks, health care and",
    "governments, addresses of one company, and actions that need a key are never offered.",
  ],
  examples: ["webrail account share-signed-in preview app.example.com list_invoices", "webrail account share-signed-in on"],
});

export const ACCOUNT_HELP = help({
  usage: ["webrail account <command> [options]"],
  about: ["Reports and settings of the account you are connected to."],
  body: [
    "  webrail account repairs                         Actions you use that broke and were repaired",
    "  webrail account report-writes [on|off|status]   Report writes made on this machine to your audit log",
    "  webrail account share-team [on|off|status]      Keep private actions in your team's space as well",
    "  webrail account share-signed-in [on|off|status] Offer actions of signed-in sites that others have too",
    "",
    "Run `webrail account <command> --help` for its options.",
  ],
  examples: ["webrail account repairs"],
});

const BENCH_CONCURRENCY_HELP = help({
  usage: ["webrail bench concurrency [options]"],
  about: [
    "Measure how many saved actions this computer can run at the same time.",
    "Uses a local test server that answers after 200 ms. No website is called.",
  ],
  options: [
    ["--runs <n>", "Runs at once (1-20000, default: 1000)"],
    ["--rounds <n>", "Times to repeat (1-20, default: 3)"],
  ],
  examples: ["webrail bench concurrency", "webrail bench concurrency --runs 200 --rounds 1"],
});

export const BENCH_HELP = help({
  usage: ["webrail bench concurrency [options]"],
  about: ["Measure webrail on this computer."],
  body: ["Run `webrail bench concurrency --help` for its options."],
  examples: ["webrail bench concurrency"],
});

const GROUPS = [
  "Get started",
  "Use actions",
  "Teach it a site",
  "Stay signed in",
  "Share with a team",
  "Check in CI",
  "Look back and debug",
] as const;

export interface CommandHelp {
  /** Heading it is listed under in `webrail --help`. */
  group: (typeof GROUPS)[number];
  /** What to type, without `webrail`, and one line about it. */
  usage: string;
  summary: string;
  /** Full help. Leave it out only when the command prints its own for `--help`. */
  text?: string;
  subcommands?: Readonly<Record<string, string>>;
}

const COMMANDS: Readonly<Record<string, CommandHelp>> = {
  init: {
    group: "Get started",
    usage: "init [client]",
    summary: "Connect Claude Code, Cursor or Codex and get a free key",
    text: INIT_HELP,
  },
  "playwright-mcp": {
    group: "Get started",
    usage: "playwright-mcp",
    summary: "Start the drop-in replacement for @playwright/mcp",
    text: PLAYWRIGHT_MCP_HELP,
  },
  mcp: { group: "Get started", usage: "mcp", summary: "Start the webrail MCP server", text: MCP_HELP },
  read: {
    group: "Get started",
    usage: "read <url>",
    summary: "Read any public page without a browser",
    text: READ_HELP,
  },
  studio: {
    group: "Get started",
    usage: "studio",
    summary: "See your sites, savings and repairs as a page, and race a browser",
    text: STUDIO_HELP,
  },
  discover: {
    group: "Use actions",
    usage: "discover [--domain <site>]",
    summary: "Find saved actions",
    text: DISCOVER_HELP,
  },
  wrap: {
    group: "Use actions",
    usage: "wrap <script>",
    summary: "Run a Playwright script that you have already, signed in",
    text: WRAP_HELP,
  },
  run: { group: "Use actions", usage: "run <domain> <action>", summary: "Run a saved action", text: RUN_HELP },
  commerce: {
    group: "Use actions",
    usage: "commerce search <words>",
    summary: "Search products in many stores at once",
    text: COMMERCE_HELP,
    subcommands: { search: COMMERCE_SEARCH_HELP },
  },
  jobs: {
    group: "Use actions",
    usage: "jobs search [words]",
    summary: "Search many company job boards at once",
    text: JOBS_HELP,
    subcommands: { search: JOBS_SEARCH_HELP },
  },
  download: {
    group: "Use actions",
    usage: "download <url>",
    summary: "Save a PDF, image, CSV or ZIP",
    text: DOWNLOAD_HELP,
  },
  sites: {
    group: "Use actions",
    usage: "sites [check]",
    summary: "See whether the sites you use still work, and repair them",
    text: SITES_HELP,
    subcommands: { check: SITES_HELP },
  },
  serve: {
    group: "Use actions",
    usage: "serve",
    summary: "Run actions from Python, Go or Java over local HTTP",
    text: SERVE_HELP,
  },
  scan: {
    group: "Teach it a site",
    usage: "scan <url>",
    summary: "Show the forms, feeds and possible actions on a page",
    text: SCAN_HELP,
  },
  compile: {
    group: "Teach it a site",
    usage: "compile <url> <action>",
    summary: "Save a task as an action (--private, --llm)",
    text: COMPILE_HELP,
  },
  learn: {
    group: "Teach it a site",
    usage: "learn <url> <action>",
    summary: "Save a read action from one page, without a window",
    text: LEARN_HELP,
  },
  login: {
    group: "Stay signed in",
    usage: "login <url>",
    summary: "Sign in once in a local browser, then use --session",
    text: LOGIN_HELP,
  },
  session: {
    group: "Stay signed in",
    usage: "session <subcommand>",
    summary: "Keep sign-ins alive and renew them automatically",
    text: SESSION_HELP,
    subcommands: {
      list: SESSION_LIST_HELP,
      status: SESSION_STATUS_HELP,
      import: SESSION_IMPORT_HELP,
      configure: SESSION_CONFIGURE_HELP,
      keepalive: SESSION_KEEPALIVE_HELP,
      learn: SESSION_LEARN_HELP,
      forget: SESSION_FORGET_HELP,
      autostart: SESSION_AUTOSTART_HELP,
      recover: SESSION_RECOVER_HELP,
      totp: SESSION_TOTP_HELP,
      delete: SESSION_DELETE_HELP,
    },
  },
  vault: {
    group: "Stay signed in",
    usage: "vault <set|list|delete>",
    summary: "Store a password for automatic sign-in",
    text: VAULT_HELP,
    subcommands: { set: VAULT_SET_HELP, list: VAULT_LIST_HELP, delete: VAULT_DELETE_HELP },
  },
  resume: {
    group: "Stay signed in",
    usage: "resume [id]",
    summary: "Finish a sign-in or human check that stopped your agent",
    text: RESUME_HELP,
  },
  logout: {
    group: "Stay signed in",
    usage: "logout",
    summary: "Delete every saved sign-in",
    text: LOGOUT_HELP,
  },
  promote: {
    group: "Share with a team",
    usage: "promote <domain/action>",
    summary: "Save an action in your project and share it through Git",
    text: PROMOTE_HELP,
  },
  trust: {
    group: "Share with a team",
    usage: "trust",
    summary: "Agree to the actions that come with this folder",
    text: TRUST_HELP,
  },
  codegen: {
    group: "Share with a team",
    usage: "codegen [--domains <a,b>]",
    summary: "Write webrail.lock and TypeScript types",
    text: CODEGEN_HELP,
  },
  dashboard: {
    group: "Share with a team",
    usage: "dashboard [--tab private]",
    summary: "Open your account: usage, private actions, team",
    text: DASHBOARD_HELP,
  },
  approvals: {
    group: "Share with a team",
    usage: "approvals [approve <id>]",
    summary: "Decide on hosted writes that wait for a person",
    text: APPROVALS_HELP,
    subcommands: { list: APPROVALS_HELP, approve: APPROVALS_HELP, deny: APPROVALS_HELP },
  },
  account: {
    group: "Share with a team",
    usage: "account <command>",
    summary: "See repaired actions; report local writes to your audit log",
    text: ACCOUNT_HELP,
    subcommands: { repairs: REPAIRS_HELP, "report-writes": REPORT_WRITES_HELP, "share-team": SHARE_TEAM_HELP, "share-signed-in": SHARE_SIGNED_IN_HELP },
  },
  whoami: {
    group: "Share with a team",
    usage: "whoami",
    summary: "Show the saved key, its plan and its use",
    text: WHOAMI_HELP,
  },
  upgrade: {
    group: "Share with a team",
    usage: "upgrade",
    summary: "Show what companies get and how to ask for it",
    text: UPGRADE_HELP,
  },
  check: {
    group: "Check in CI",
    usage: "check --offline",
    summary: "Test saved actions with recorded answers",
    text: CHECK_HELP,
  },
  snapshot: {
    group: "Check in CI",
    usage: "snapshot <domain> <action>",
    summary: "Record an answer for the offline check",
    text: SNAPSHOT_HELP,
  },
  "init-ci": {
    group: "Check in CI",
    usage: "init-ci",
    summary: "Add a GitHub Actions workflow that runs the check",
    text: INIT_CI_HELP,
  },
  policy: {
    group: "Check in CI",
    usage: "policy <init|show|check>",
    summary: "Decide which sites and writes are allowed",
    text: POLICY_HELP,
    subcommands: { init: POLICY_INIT_HELP, show: POLICY_SHOW_HELP, check: POLICY_CHECK_HELP },
  },
  chrome: {
    group: "Use actions",
    usage: "chrome <on|off|status>",
    summary: "Let sites that refuse everything else be read in your own Chrome (Mac)",
    text: CHROME_HELP,
  },
  codes: {
    group: "Use actions",
    usage: "codes <on|off>",
    summary: "Take sign-in codes from your mailbox (off until you turn it on)",
    text: CODES_HELP,
  },
  agent: {
    group: "Get started",
    usage: "agent",
    summary: "Connect your own Codex or Claude Code to fix what breaks",
    text: AGENT_HELP,
  },
  answer: {
    group: "Use actions",
    usage: "answer <site> <action> <id>",
    summary: "Answer once what an action asked, and have it remembered",
    text: ANSWER_HELP,
  },
  watch: {
    group: "Use actions",
    usage: "watch <site> <action>",
    summary: "Hear about a lower price, a new entry or another status",
    text: WATCH_HELP,
  },
  replay: {
    group: "Look back and debug",
    usage: "replay --last",
    summary: "Show a past run again (--list, --export-html)",
    text: REPLAY_HELP,
  },
  stats: {
    group: "Look back and debug",
    usage: "stats [--card]",
    summary: "Show the time and money saved on this computer",
    text: STATS_HELP,
  },
  report: {
    group: "Look back and debug",
    usage: "report <url>",
    summary: "Grade how easily an agent can use a page",
    text: REPORT_HELP,
  },
  doctor: {
    group: "Look back and debug",
    usage: "doctor",
    summary: "Check that this computer is ready",
    text: DOCTOR_HELP,
  },
  "install-browser": {
    group: "Look back and debug",
    usage: "install-browser",
    summary: "Fetch a Chromium, when there is no Google Chrome",
    text: INSTALL_BROWSER_HELP,
  },
  bench: {
    group: "Look back and debug",
    usage: "bench concurrency",
    summary: "Measure how many runs this computer can do at once",
    text: BENCH_HELP,
    subcommands: { concurrency: BENCH_CONCURRENCY_HELP },
  },
};

/** Other names the dispatcher accepts. */
const ALIASES: Readonly<Record<string, string>> = { "page-state": "read", record: "compile" };

function own<T>(table: Readonly<Record<string, T>>, key: string | undefined): T | undefined {
  return key !== undefined && Object.hasOwn(table, key) ? table[key] : undefined;
}

/** The command someone most likely meant: one or two letters off, or the start of it. */
export function closestCommand(typed: string): string | undefined {
  const word = typed.toLowerCase();
  const distance = (a: string, b: string): number => {
    let row = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const next = [i];
      for (let j = 1; j <= b.length; j++) {
        next[j] = Math.min(row[j]! + 1, next[j - 1]! + 1, row[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
      row = next;
    }
    return row[b.length]!;
  };
  const ranked = Object.keys(COMMANDS)
    .map((name) => ({ name, off: word.length >= 3 && name.startsWith(word) ? 0 : distance(word, name) }))
    .sort((a, b) => a.off - b.off);
  const best = ranked[0];
  return best && best.off <= Math.min(2, Math.floor(word.length / 2)) ? best.name : undefined;
}

export function unknownCommand(typed: string): string {
  const meant = closestCommand(typed);
  return meant
    ? `Unknown command: ${typed}. Did you mean \`webrail ${meant}\`?`
    : `Unknown command: ${typed}. Run \`webrail help\` to see all commands.`;
}

/** `webrail --help`: every command on one line, grouped by what people want to do. */
export function rootHelp(version: string): string {
  const entries = Object.values(COMMANDS);
  const width = Math.max(...entries.map((c) => c.usage.length));
  return [
    `webrail ${version}`,
    "",
    "Usage: webrail <command> [options]",
    "",
    ...GROUPS.flatMap((group) => [
      `${group}:`,
      ...entries
        .filter((c) => c.group === group)
        .map((c) => `  webrail ${c.usage.padEnd(width)}  ${c.summary}`),
      "",
    ]),
    "Run `webrail` alone to see your sites, once you have used one.",
    "Run `webrail <command> --help` for options and examples. It never changes anything.",
  ].join("\n");
}

/**
 * The help a command line asks for, or null when it asks for none. Everything after `--` belongs to
 * the command. An unknown command returns null too, so that it is reported as unknown.
 */
export function requestedHelp(argv: readonly string[], version: string): string | null {
  const end = argv.indexOf("--");
  const args = end >= 0 ? argv.slice(0, end) : argv;
  const isFlag = (arg: string | undefined) => arg === "--help" || arg === "-h";
  if (args.length === 0 && end < 0) return rootHelp(version);
  if (isFlag(args[0]) || (args[0] === "help" && args.slice(1).every(isFlag))) return rootHelp(version);

  const asked = args[0] === "help" ? args.slice(1) : args.some(isFlag) ? args : null;
  if (!asked) return null;
  const entry = own(COMMANDS, own(ALIASES, asked[0]) ?? asked[0]);
  if (!entry) return null;
  const sub = asked.slice(1).find((arg) => !arg.startsWith("-"));
  const text = own(entry.subcommands ?? {}, sub) ?? entry.text;
  // A command with its own help still has to run to print it.
  return text ?? (args[0] === "help" ? `Run \`webrail ${asked[0]} --help\`.` : null);
}
