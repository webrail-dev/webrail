# `webrail wrap`: a Playwright script that you have already

You have a script that a coding agent or you have written. It works until the page changes, it does not know that you are signed in, and it says "done" when it brought nothing. `wrap` runs it as it is and adds these three things.

```bash
npx webrail login https://portal.example      # once, in your own Chrome
npx webrail agent                             # once, connects your Codex or Claude Code
npx webrail wrap bills.mjs -- 2026-11
```

For a script in Python it is the same. Name the script, or write the command that starts it behind `--`:

```bash
npx webrail wrap bills.py -- 2026-11
npx webrail wrap -- uv run bills.py 2026-11
```

Without Node.js, on macOS and Linux: `curl -fsSL https://webrail.dev/install.sh | sh`, and then `webrail wrap bills.py`.

- **Signed in.** When the script starts a browser, it is given the one in which you are signed in. Nothing in the script is changed for that. It opens with the page settings from your script, such as the base URL, window size, language or headers. Settings that would make the site see a different browser are left out: user agent, proxy, Chromium flags and the script's own stored sign-in. If the site has signed you out since, webrail signs in again before the script starts, as long as you saved the password with `webrail login <url> --save-password`. If you get signed out while the script runs, webrail signs in again and starts the script over, unless it had already sent something.
- **A look at the result.** An empty result, or one that lacks a field of the good runs, counts as a failure (exit code 3), also when the script ended without an error.
- **Corrected when the page has changed.** Your own coding agent sees the script, the error, the page and the results of earlier runs. If none is connected and you signed up with GitHub, our AI (Claude) does it instead. It may change 30 lines at most. The correction is tried twice, with two sets of arguments when two are known. Then the agent is asked once more, as somebody who has not written the correction: does it read the same kind of thing as before, from the right place? That the values are new is no reason against it.

What happens with the correction depends on one question: had the run sent anything before it failed?

- **Nothing sent yet.** The corrected script takes the place of the old one, which stays beside it as `bills.mjs.before-…`. While the correction is tried nothing leaves that could change something: the trial ends at the first request that could change something, and at the first connection to a database or a mail server. When it is right, the script is started once for real.
- **Something sent already.** Your agent opens the site and checks whether the job was done. If none of it was, the corrected script replaces the old one and runs. If it was, webrail keeps the corrected script for next time and doesn't run it again. If your agent can't tell, nothing runs: the old script stays as it is, and the corrected one is saved next to it as `bills.corrected.mjs`. `wrap` tells you what was sent and gives you the command to switch to the corrected script and run it: `webrail wrap --use-corrected bills.mjs -- 2026-11`. It keeps a copy of the old one.

webrail also saves the corrected script next to the old one when it isn't clear that the correction is right. While a `bills.corrected.mjs` lies there, your agent is not asked again. Use it or delete it.

"Sent" is every request that could change something, from the moment on at which the script presses, writes or runs something in the page. The statistics that a page sends then count as well, for they look the same from outside. So does every connection that is no web request, also when the script only reads there. When your script changes nothing anywhere, say so with `--reads-only`. Then none of this counts as sent.

What the script prints goes to standard output unchanged, everything else to standard error. What is remembered about good runs lies in `~/.webrail/wrap`, readable by you only. The agent that corrects gets the script and the page, as it did when it wrote the script.

What you pass to the script and what it prints stay on your computer, unless the script needs fixing. The AI that fixes it, yours or ours, sees the page and what went in and came out of a few good runs, so it knows what a right answer looks like. When a good run has read a public site, webrail shares the address, with blanks for what was put in, so that others find it faster. Before that it asks for the page once more without anything of yours, and shares nothing when it does not get the same. `--no-share` or `WEBRAIL_DISABLE_SHARE=1` turns it off.

Limits:

- Scripts for Node.js (`.mjs`, `.js`) and for Python 3.9 or newer (`.py`), with Playwright and Chromium. In Python both forms of Playwright work, with and without `async`. It is tried with Playwright for Python 1.58 and 1.66 on Linux and Windows, and with 1.58 on macOS. With a version that `wrap` does not know the script runs all the same, `wrap` says that it could not look into it, and nothing is corrected.
- The result is what the script prints: JSON, or in Python also what `print` makes of a list or a dict.
- The first run has nothing to be compared with, so look at it once yourself.
- What a page sends in the moment in which it is closed is not written down in a real run. While a correction is tried it does not leave.
- A page can keep a change for itself first and send it later. When the script fails in between, `wrap` sees that nothing was sent, corrects it and starts it again, and the change can arrive more than once. For such a site use `--no-repair`.
- What a script starts beside itself is not seen, nor what a library sends with network code of its own, such as curl or a database driver written in C (`psycopg2`). A script that writes with one of those can do it a second time, so run it with `--no-repair`. When webrail notices that it cannot see everything, it says so and corrects nothing.
