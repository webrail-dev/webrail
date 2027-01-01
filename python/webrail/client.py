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
import tempfile
import threading
from typing import Any

# The npm package that is started when `webrail` is not installed.
NPM_PACKAGE = "webrail@^1.5.1"
# Where the installer for computers without Node.js puts the command. Not every shell looks there.
OWN_FOLDER = os.path.join("~", ".local", "bin")


class WebrailError(RuntimeError):
    """The webrail server could not be started, stopped by itself, or did not answer in time."""


def default_command() -> list[str]:
    """`webrail mcp` when it is installed, otherwise `npx -y webrail mcp`."""
    if own := os.environ.get("WEBRAIL_COMMAND"):
        return json.loads(own) if own.startswith("[") else [own, "mcp"]
    if installed := shutil.which("webrail") or shutil.which("webrail", path=os.path.expanduser(OWN_FOLDER)):
        return [installed, "mcp"]
    if npx := shutil.which("npx"):
        return [npx, "-y", NPM_PACKAGE, "mcp"]
    raise WebrailError("webrail runs on Node.js 20 or newer, and neither `webrail` nor `npx` was found. Get Node.js from https://nodejs.org, or on macOS and Linux webrail with a Node.js of its own: curl -fsSL https://webrail.dev/install.sh | sh")


class Webrail:
    """Starts the local server with the first call and keeps it until close(). Safe to use from several threads."""

    def __init__(self, command: list[str] | None = None, *, env: dict[str, str] | None = None, timeout: float = 150.0):
        self._command, self._env, self._timeout = command, env, timeout
        self._process: subprocess.Popen[str] | None = None
        self._answers: queue.Queue[dict | None] = queue.Queue()
        self._lock, self._id = threading.Lock(), 0
        self._errors: Any = None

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
        with self._lock:
            result = self._ask("tools/call", {"name": tool, "arguments": arguments})
        text = "\n".join(part.get("text", "") for part in result.get("content", []) if part.get("type") == "text")
        try:
            answer = json.loads(text)
        except ValueError:
            return {"ok": not result.get("isError", False), "text": text}
        if not isinstance(answer, dict):
            return {"ok": True, "result": answer}
        if result.get("isError") and "ok" not in answer:
            answer["ok"] = False
        return answer

    def takes(self, tool: str, option: str) -> bool:
        """Whether the server that runs here knows an option of a tool. An older one leaves out what it does not know, without a word."""
        with self._lock:
            tools = self._ask("tools/list", {})["tools"]
        return any(t["name"] == tool and option in t.get("inputSchema", {}).get("properties", {}) for t in tools)

    # The connection: one JSON message a line, over the input and output of the server.

    def _start(self) -> None:
        self._errors = tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace")
        self._answers = queue.Queue()
        try:
            self._process = subprocess.Popen(
                self._command or default_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._errors,
                text=True, encoding="utf-8", env={**os.environ, **(self._env or {})},
            )
        except OSError as error:
            raise WebrailError(f"webrail could not be started: {error}") from error
        threading.Thread(target=self._listen, args=(self._process, self._answers), daemon=True).start()
        atexit.register(self.close)
        self._send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "webrail-python", "version": "0.1.0"}})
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
            raise WebrailError(self._why("The webrail server is gone.")) from error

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
                raise WebrailError(self._why("The webrail server stopped."))
            if message["id"] == self._id:
                if "error" in message:
                    raise WebrailError(str(message["error"].get("message", message["error"])))
                return message["result"]

    def _ask(self, method: str, params: dict) -> dict:
        if self._process is None or self._process.poll() is not None:
            self.close()
            self._start()
        return self._send(method, params)

    def _why(self, text: str) -> str:
        try:
            self._errors.seek(0)
            last = self._errors.read()[-600:].strip()
        except (OSError, ValueError, AttributeError):
            last = ""
        self.close()
        return f"{text} It said: {last}" if last else text

    def close(self) -> None:
        """Ends the server. The next call starts it again."""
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
