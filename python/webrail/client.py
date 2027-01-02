"""A small client for the local webrail server (`webrail mcp`). Standard library only.

with Webrail() as w:
    print(w.run("news.ycombinator.com", "frontpage_stories", limit=3)["items"])
"""

from __future__ import annotations

import atexit
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
from typing import Any

# The npm package that is started when `webrail` is not installed.
NPM_PACKAGE = "webrail@1"
# Where the installer for computers without Node.js puts the command. Not every shell looks there.
OWN_FOLDER = os.path.join("~", ".local", "bin")


class WebrailError(RuntimeError):
    """The webrail server could not be started, stopped by itself, or did not answer in time. said: what it wrote before that, for the person and not for a model."""

    def __init__(self, text: str, said: str = ""):
        super().__init__(text)
        self.said = said

    def __str__(self) -> str:
        return f"{self.args[0]} It said: {self.said}" if self.said else self.args[0]


def _find(name: str, path: str | None = None) -> str | None:
    """A command that is installed. What changes with the folder one is in, such as ./node_modules/.bin, can be anybody's. Windows looks in that folder too."""
    places = (path or os.environ.get("PATH", "")).split(os.pathsep)
    found = shutil.which(name, path=os.pathsep.join(place for place in places if os.path.isabs(place)))
    return found if found and os.path.isabs(found) else None


def default_command() -> list[str]:
    """`webrail mcp` when it is installed, otherwise `npx -y webrail mcp`."""
    if own := os.environ.get("WEBRAIL_COMMAND"):
        return json.loads(own) if own.startswith("[") else [own, "mcp"]
    if installed := _find("webrail") or _find("webrail", path=os.path.expanduser(OWN_FOLDER)):
        return [installed, "mcp"]
    if npx := _find("npx"):
        return [npx, "-y", NPM_PACKAGE, "mcp"]
    raise WebrailError("webrail runs on Node.js 20 or newer, and neither `webrail` nor `npx` was found. Get Node.js from https://nodejs.org, or on macOS and Linux webrail with a Node.js of its own: curl -fsSL https://webrail.dev/install.sh | sh")


def _rules(folder: str) -> str | None:
    return next(filter(os.path.exists, (os.path.join(folder, "webrail.policy.json"), os.path.join(folder, ".webrail", "policy.json"))), None)


class Webrail:
    """Starts the local server with the first call and keeps it until close(). Safe to use from several threads.

    The server knows only what was saved before it was started, and a run can put that back over what was saved since. A program that
    runs for long calls close() now and then: the next call starts a new one. The tools for Browser Use do so by themselves.

    command, and files in params: with their full paths, because the server runs in the home folder. The folder one is in can be
    anybody's, and only its webrail.policy.json counts. folder: a project of yours whose .webrail/tools and webrail.lock are to count too.
    """

    def __init__(self, command: list[str] | None = None, *, env: dict[str, str] | None = None, timeout: float = 150.0, folder: str | None = None):
        self._command, self._env, self._timeout, self._folder = command, env, timeout, folder
        self._process: subprocess.Popen[str] | None = None
        self._answers: queue.Queue[dict | None] = queue.Queue()
        self.lock, self._id = threading.Lock(), 0
        self._errors: Any = None
        self._others: list[Webrail] = []

    def with_env(self, env: dict[str, str]) -> Webrail:
        """Another server, started like this one and with these settings as well. close() of this one ends it too."""
        other = Webrail(self._command, env={**(self._env or {}), **env}, timeout=self._timeout, folder=self._folder)
        self._others.append(other)
        return other

    # What webrail can do. Every answer is the JSON of the server; a failed run has "ok": false and says why.

    def discover(self, domain: str, intent: str | None = None) -> dict:
        """The saved actions of a site, or the one with this name, with the values each one takes."""
        return self.call("webrail_discover", domain=domain, **({"intent": intent} if intent else {}))

    def run(self, domain: str, intent: str, params: dict | None = None, **options: Any) -> dict:
        """Run a saved action. Options are those of webrail_run, such as limit, dryRun, onlyReads, useSession or answer."""
        return self.call("webrail_run", domain=domain, intent=intent, params=params or {}, **options)

    def read(self, url: str) -> dict:
        """Read a public page as short structured text, without a browser."""
        return self.call("webrail_page_state", url=url)

    def learn(self, url: str, intent: str, example: Any = None, given: dict | None = None, **options: Any) -> dict:
        """Save how to read a page. example: the values as they stand there. given: which of them will be others next time."""
        more = {k: v for k, v in {"example": example, "given": given, **options}.items() if v is not None}
        return self.call("webrail_learn", url=url, intent=intent, **more)

    def call(self, tool: str, **arguments: Any) -> dict:
        """Call any tool of the server by its name."""
        with self.lock:
            result = self._ask("tools/call", {"name": tool, "arguments": arguments})
        texts = [part.get("text", "") for part in result.get("content", []) if part.get("type") == "text"]
        # The first run on a computer comes with sentences for the person beside the answer.
        for i, text in enumerate(texts):
            try:
                answer = json.loads(text)
            except ValueError:
                continue
            notes = texts[:i] + texts[i + 1 :]
            break
        else:
            return {"ok": not result.get("isError", False), "text": "\n".join(texts)}
        if not isinstance(answer, dict):
            answer = {"ok": not result.get("isError", False), "result": answer}
        if result.get("isError") and "ok" not in answer:
            answer["ok"] = False
        if notes:
            answer["notes"] = notes
            # They come only once, and a program may not show them to anybody.
            print(*notes, sep="\n", file=sys.stderr)
        return answer

    def takes(self, tool: str, option: str) -> bool:
        """Whether the server that runs here knows an option of a tool. An older one leaves out what it does not know, without a word."""
        with self.lock:
            tools = self._ask("tools/list", {})["tools"]
        return any(t["name"] == tool and option in t.get("inputSchema", {}).get("properties", {}) for t in tools)

    # The connection: one JSON message a line, over the input and output of the server.

    def _start(self) -> None:
        self._errors = tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace")
        self._answers = queue.Queue()
        # A program that repairs saved functions gets the key of the account and the values of the run on its command line. Only with env=.
        env = {**os.environ, "WEBRAIL_COMPILER_AGENT": "", "WEBRAIL_REPAIR_AGENT": "", **(self._env or {})}
        folder = self._folder or env.get("USERPROFILE" if os.name == "nt" else "HOME") or os.path.expanduser("~")
        try:
            here = _rules(os.getcwd())
        except FileNotFoundError:  # the folder one was in is gone
            here = None
        named, own = env.get("WEBRAIL_POLICY_PATH"), _rules(folder)
        if not named and here and own and not os.path.samefile(here, own):
            raise WebrailError("There are two files with rules. Name the one that counts in WEBRAIL_POLICY_PATH.", f"{own} and {here}")
        if named or here:
            env["WEBRAIL_POLICY_PATH"] = os.path.abspath(named or here)
        try:
            self._process = subprocess.Popen(
                self._command or default_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._errors,
                text=True, encoding="utf-8", env=env, cwd=folder,
            )
        except OSError as error:
            raise WebrailError("webrail could not be started.", str(error)) from error
        threading.Thread(target=self._listen, args=(self._process, self._answers), daemon=True).start()
        atexit.register(self.close)
        self._send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "webrail-python", "version": "0.1.2"}})
        self._write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    @staticmethod
    def _listen(process: subprocess.Popen[str], answers: queue.Queue) -> None:
        for line in process.stdout or ():
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if isinstance(message, dict) and "id" in message and ("result" in message or "error" in message):
                answers.put(message)
        answers.put(None)

    def _write(self, message: dict) -> None:
        assert self._process and self._process.stdin
        try:
            self._process.stdin.write(json.dumps(message) + "\n")
            self._process.stdin.flush()
        except (OSError, ValueError) as error:
            raise self._ended("The webrail server is gone.") from error

    def _send(self, method: str, params: dict) -> dict:
        self._id += 1
        self._write({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params})
        while True:
            try:
                message = self._answers.get(timeout=self._timeout)
            except queue.Empty:
                self.close()  # what it was doing is not known any more, so the next call starts a new one
                raise WebrailError(f"webrail gave no answer within {self._timeout:g} seconds. A step that changes something may have been done: look before you repeat it.") from None
            if message is None:
                raise self._ended("The webrail server stopped.")
            if message["id"] == self._id:
                if "error" in message:
                    raise WebrailError(str(message["error"].get("message", message["error"])))
                return message["result"]

    def _ask(self, method: str, params: dict) -> dict:
        if self._process is None or self._process.poll() is not None:
            self.close()
            self._start()
        return self._send(method, params)

    def _ended(self, text: str) -> WebrailError:
        try:
            self._errors.seek(0)
            last = self._errors.read()[-600:].strip()
        except (OSError, ValueError, AttributeError):
            last = ""
        self.close()
        return WebrailError(text, last)

    def close(self) -> None:
        """Ends the server. The next call starts it again."""
        for other in self._others:
            other.close()
        process, self._process = self._process, None
        if process is not None:
            try:
                if process.stdin:
                    process.stdin.close()  # the server ends by itself when its input ends
                process.wait(10)
            except (OSError, subprocess.TimeoutExpired):
                process.kill()
                process.wait()
        if self._errors is not None:
            self._errors.close()
            self._errors = None
        atexit.unregister(self.close)

    def __enter__(self) -> Webrail:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
