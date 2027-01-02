# webrail for Python

Lets a [Browser Use](https://github.com/browser-use/browser-use) agent, or any Python program, run web actions that [webrail](https://github.com/webrail-dev/webrail) has saved, instead of working them out in a browser each time.

It is a thin helper: it starts the local webrail server and passes calls on. It has no Python dependencies of its own. It needs Node.js 20.19 or newer, or on macOS and Linux webrail with a Node.js of its own: `curl -fsSL https://webrail.dev/install.sh | sh`.

```bash
pip install "webrail[browser-use] @ git+https://github.com/webrail-dev/webrail#subdirectory=python"
```

## With Browser Use

```python
from browser_use import Agent
from webrail import browser_use_tools

Agent("Give me the three newest stories on Hacker News", tools=browser_use_tools()).run_sync()
```

For Browser Use 1.0 or newer (Python 3.11 or newer). The agent gets four tools next to its browser:

| Tool | What it does |
|---|---|
| `webrail_discover` | lists the saved actions of a site |
| `webrail_run` | runs one of them |
| `webrail_read` | reads a public page as short text, without a browser |
| `webrail_learn` | saves how to read a page, for the next run |

Options of `browser_use_tools`:

- `tools=my_tools` adds them to your own `browser_use.Tools`.
- `writes=True` lets the agent run saved actions that change something on a site or attach a file of yours. Without it, a run is refused when webrail can tell that it would change something, also when the action was saved as a reading one. It cannot tell in every case: some sites change something when a plain address is opened, and `webrail_read` and `webrail_learn` open any address that the agent could open in its own browser. Look at the saved actions of a site before you let an agent use them.
- `signed_in=True` uses the sign-in that you saved with `npx webrail login <url>`. Without it, no saved sign-in is used, for running and for saving. To save a page behind a sign-in, the agent needs `writes=True` as well, because it chooses the address that is opened. When you pass your own `client=`, the tools start another server with the same settings, and it ends together with yours.

These two are about webrail. What the agent does in its own browser is not affected by them.

**Before you set `writes=True`:** when a page has changed, webrail stops before the button and asks whether it is the right one. In a coding agent you see that question. Here the model answers it by itself and nobody else sees it. It is told to stop when it is not sure, and never to say yes to get past the question, but that is an instruction and no lock. For anything that cannot be undone, leave `writes` out and run the action yourself.

## Without an agent

```python
from webrail import Webrail

with Webrail() as web:
    print(web.run("news.ycombinator.com", "frontpage_stories", limit=3)["items"])
```

Or in a terminal:

```bash
python -m webrail discover news.ycombinator.com
python -m webrail run news.ycombinator.com frontpage_stories
```

The server runs in your home folder, so give files with their full paths. From the folder you are in, only `webrail.policy.json` counts. For a project of yours with its own `.webrail/tools`, use `Webrail(folder="/path/to/project")`.

A failed run does not raise an error: the answer has `"ok": false` and says why. `WebrailError` means that the server itself could not be started or did not answer.

## What to know before you use it

- The agent still uses its model to choose and call a tool. Only the saved action itself runs without one.
- A saved action helps when the same thing is done again. For a page that is read once, it saves nothing.
- With `Agent(...)` as above, Browser Use 1.0 starts its own cloud browser, which it bills. Pass `browser=Browser("chromium")` to stay on your computer. webrail itself always runs on your computer.
- Some sites refuse programs. webrail does not get around that, and it does not solve human checks.
- An action that presses a button can ask whether it is the right one when the page has changed. The answer then has a `question`.
- When a call gives no answer in time, or says `WRITE_OUTCOME_UNCERTAIN`, something may have been done already. Look before you repeat it.

## Tests

```bash
pip install -e '.[browser-use]' pytest
(cd .. && npm run build)
pytest                         # with a stand-in server and with the real one
WEBRAIL_TEST_AGENT=1 pytest    # also a whole agent with a hidden Chrome; costs nothing
```
