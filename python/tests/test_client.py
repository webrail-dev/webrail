import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from webrail import Webrail, WebrailError
from webrail.client import NPM_PACKAGE, default_command


def test_a_run_passes_everything_on_and_gives_the_answer_back(fake):
    answer = fake.run("books.example", "list_books", {"q": "emma é"}, limit=3)
    assert answer["ok"] and answer["got"] == {"domain": "books.example", "intent": "list_books", "params": {"q": "emma é"}, "limit": 3}


def test_the_server_starts_once_and_again_after_close(fake):
    fake.discover("books.example")
    first = fake._process.pid
    fake.read("https://books.example/")
    assert fake._process.pid == first
    fake.close()
    assert fake.discover("books.example")["actions"] and fake._process.pid != first


def test_several_threads_get_their_own_answers(fake):
    got = {}

    def ask(n):
        got[n] = fake.run("books.example", "list_books", {"n": n})["got"]["params"]["n"]

    threads = [threading.Thread(target=ask, args=(n,)) for n in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert got == {n: n for n in range(12)}


def test_a_server_that_breaks_says_why_and_the_next_call_works(fake):
    with pytest.raises(WebrailError, match="something broke inside"):
        fake.run("books.example", "crash")
    assert fake.run("books.example", "list_books")["ok"]


def test_no_answer_in_time_is_an_error_and_never_repeated(fake):
    fake.discover("books.example")
    fake._timeout = 0.5
    begun = time.time()
    with pytest.raises(WebrailError, match="look before you repeat"):
        fake.run("books.example", "slow")
    assert time.time() - begun < 14
    assert [a["arguments"]["intent"] for a in fake.asked() if a["name"] == "webrail_run"] == ["slow"]


def test_a_program_that_is_not_there():
    with pytest.raises(WebrailError, match="could not be started"):
        Webrail(["/no/such/program"]).discover("a.example")


def test_which_command_is_started(monkeypatch):
    monkeypatch.delenv("WEBRAIL_COMMAND", raising=False)
    monkeypatch.setattr("shutil.which", lambda name, path=None: f"/bin/{name}")
    assert default_command() == ["/bin/webrail", "mcp"]
    # Installed without Node.js, and this program does not have ~/.local/bin on its PATH.
    monkeypatch.setenv("HOME", "/home/zoe")
    monkeypatch.setattr("shutil.which", lambda name, path=None: f"{path}/{name}" if path else None)
    assert default_command() == ["/home/zoe/.local/bin/webrail", "mcp"]
    monkeypatch.setattr("shutil.which", lambda name, path=None: "/bin/npx" if name == "npx" else None)
    assert default_command() == ["/bin/npx", "-y", NPM_PACKAGE, "mcp"]
    monkeypatch.setattr("shutil.which", lambda name, path=None: None)
    with pytest.raises(WebrailError, match="Node.js 20"):
        default_command()
    monkeypatch.setenv("WEBRAIL_COMMAND", '["node", "cli.js", "mcp"]')
    assert default_command() == ["node", "cli.js", "mcp"]


def test_nothing_is_left_running_when_python_ends(tmp_path):
    code = f"import sys; sys.path.insert(0, {str(Path(__file__).parents[1])!r}); from webrail import Webrail; w = Webrail([sys.executable, {str(Path(__file__).with_name('fake_server.py'))!r}], env={{'FAKE_LOG': {str(tmp_path / 'l')!r}}}); w.discover('a'); print(w._process.pid)"
    pid = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    assert subprocess.run(["ps", "-p", pid], capture_output=True).returncode == 1


def test_the_real_server_answers(real):
    actions = [a["intent"] for a in real.discover("news.ycombinator.com")["actions"]]
    assert "frontpage_stories" in actions
    wrong = real.run("news.ycombinator.com", "no_such_action")
    assert wrong["ok"] is False and wrong.get("error")
