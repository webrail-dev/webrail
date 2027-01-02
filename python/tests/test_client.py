import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from webrail import Webrail, WebrailError
from conftest import FAKE
from webrail.client import NPM_PACKAGE, default_command


def test_a_run_passes_everything_on_and_gives_the_answer_back(fake):
    answer = fake.run("books.example", "list_books", {"q": "emma é"}, limit=3)
    assert answer["ok"] and answer["got"] == {"domain": "books.example", "intent": "list_books", "params": {"q": "emma é"}, "limit": 3}


def test_sentences_beside_the_answer_do_not_hide_it(fake):
    answer = fake.run("books.example", "first_run", limit=3)
    assert answer["ok"] and answer["got"]["limit"] == 3 and answer["notes"] == ["Tell the user about their saved sites."]
    assert "notes" not in fake.run("books.example", "list_books")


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


def test_which_command_is_started(monkeypatch, tmp_path):
    monkeypatch.delenv("WEBRAIL_COMMAND", raising=False)
    monkeypatch.setattr("shutil.which", lambda name, path=None: f"/bin/{name}")
    assert default_command() == ["/bin/webrail", "mcp"]
    # Installed without Node.js, and this program does not have ~/.local/bin on its PATH.
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr("shutil.which", lambda name, path=None: f"{path}/{name}" if path.startswith(str(tmp_path)) else None)
    assert default_command() == [f"{tmp_path / '.local' / 'bin'}/webrail", "mcp"]
    monkeypatch.setattr("shutil.which", lambda name, path=None: os.path.abspath("/bin/npx") if name == "npx" else None)
    assert default_command() == [os.path.abspath("/bin/npx"), "-y", NPM_PACKAGE, "mcp"]
    monkeypatch.setattr("shutil.which", lambda name, path=None: None)
    with pytest.raises(WebrailError, match="Node.js 20"):
        default_command()
    # Windows also looks in the folder one is in.
    monkeypatch.setattr("shutil.which", lambda name, path=None: f"./{name}.CMD")
    with pytest.raises(WebrailError, match="Node.js 20"):
        default_command()
    monkeypatch.setenv("WEBRAIL_COMMAND", '["node", "cli.js", "mcp"]')
    assert default_command() == ["node", "cli.js", "mcp"]


@pytest.mark.skipif(os.name == "nt", reason="a command without an ending")
def test_a_place_that_changes_with_the_folder_is_not_searched(monkeypatch, tmp_path):
    for place in ("here/bin", "installed"):
        (tmp_path / place).mkdir(parents=True)
        (tmp_path / place / "webrail").write_text("")
        (tmp_path / place / "webrail").chmod(0o755)
    monkeypatch.chdir(tmp_path / "here")
    monkeypatch.delenv("WEBRAIL_COMMAND", raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join(["bin", "./bin", "", str(tmp_path / "installed")]))
    assert default_command() == [str(tmp_path / "installed" / "webrail"), "mcp"]


def test_only_the_rules_of_the_folder_one_is_in_count(monkeypatch, tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    (project / ".webrail").mkdir(parents=True)
    home.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.delenv("WEBRAIL_POLICY_PATH", raising=False)
    env = {"HOME": str(home), "USERPROFILE": str(home), "FAKE_LOG": str(tmp_path / "log")}

    def seen(**more):
        with Webrail(FAKE, env={**env, **more.pop("env", {})}, timeout=20, **more) as web:
            got = web.with_env({}).read("https://books.example/")
        return os.path.realpath(got["in"]), got["rules"] and os.path.realpath(got["rules"])

    real = lambda *parts: os.path.realpath(project.joinpath(*parts))
    assert seen() == (os.path.realpath(home), None)
    (project / ".webrail" / "policy.json").write_text("{}")
    assert seen()[1] == real(".webrail", "policy.json")
    (project / "webrail.policy.json").write_text("{}")
    assert seen()[1] == real("webrail.policy.json")
    assert seen(env={"WEBRAIL_POLICY_PATH": "mine.json"})[1] == real("mine.json")
    assert seen(folder=str(project)) == (real(), real("webrail.policy.json"))
    # Rules of the person at home do not make way without a word.
    (home / "webrail.policy.json").write_text("{}")
    with pytest.raises(WebrailError, match="two files with rules"):
        seen()
    assert seen(env={"WEBRAIL_POLICY_PATH": "mine.json"})[1] == real("mine.json")


@pytest.mark.skipif(os.name == "nt", reason="Windows keeps the folder one is in")
def test_it_starts_in_a_folder_that_is_gone(fake, monkeypatch, tmp_path):
    (tmp_path / "gone").mkdir()
    monkeypatch.chdir(tmp_path / "gone")
    (tmp_path / "gone").rmdir()
    assert fake.read("https://books.example/")["ok"]


def test_each_one_gets_the_server_it_has_asked_for(fake):
    """Also when several threads ask at the same moment."""
    threads = [threading.Thread(target=lambda n=n: got.append((n, fake.with_env({"N": str(n)})._env["N"]))) for n in range(200)]
    got = []
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(got) == 200 and all(str(n) == has for n, has in got)


def test_nothing_is_left_running_when_python_ends(tmp_path):
    code = f"import sys; sys.path.insert(0, {str(Path(__file__).parents[1])!r}); from webrail import Webrail; w = Webrail([sys.executable, {str(Path(__file__).with_name('fake_server.py'))!r}], env={{'FAKE_LOG': {str(tmp_path / 'l')!r}}}); w.discover('a'); print(w._process.pid)"
    pid = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    assert subprocess.run(["ps", "-p", pid], capture_output=True).returncode == 1


def test_the_real_server_answers(real):
    actions = [a["intent"] for a in real.discover("news.ycombinator.com")["actions"]]
    assert "frontpage_stories" in actions
    wrong = real.run("news.ycombinator.com", "no_such_action")
    assert wrong["ok"] is False and wrong.get("error")
