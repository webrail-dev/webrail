import asyncio
import http.server
import json
import threading

import pytest

pytest.importorskip("browser_use", reason="pip install 'webrail[browser-use]'")

from browser_use import Tools
from webrail import browser_use_tools


def use(tools, name, **arguments):
    """Calls a tool the way the agent does: arguments checked against the schema the model was given."""
    tool = next(t for t in tools.functions if t.name == name)
    checked = tool.function_schema.validator.validate_python(arguments)
    return json.loads(asyncio.run(tool.function_schema.call(checked, None)))


def test_names_and_your_own_tools_stay(fake):
    mine = Tools()

    @mine.action("Looks up a price")
    def get_price(sku: str) -> str:
        return sku

    assert browser_use_tools(mine, client=fake) is mine
    assert [t.name for t in mine.functions] == ["get_price", "webrail_discover", "webrail_run", "webrail_read", "webrail_learn"]


def test_a_reading_action_runs_and_the_model_sees_no_tracing(fake):
    answer = use(browser_use_tools(client=fake), "webrail_run", domain="books.example", intent="list_books", params={"q": "a"})
    assert answer["ok"] and "traceId" not in answer and "_webrail" not in answer
    assert "useSession" not in answer["got"]


def test_an_action_that_changes_something_needs_the_yes_of_the_person(fake):
    refused = use(browser_use_tools(client=fake), "webrail_run", domain="books.example", intent="order_book")
    assert refused["ok"] is False and "writes=True" in refused["error"]
    unknown = use(browser_use_tools(client=fake), "webrail_run", domain="other.example", intent="order_book")
    assert unknown["ok"] is False
    assert not [a for a in fake.asked() if a["name"] == "webrail_run"]
    assert use(browser_use_tools(client=fake, writes=True), "webrail_run", domain="books.example", intent="order_book")["ok"]


def test_reading_only_is_asked_of_the_server_too(fake):
    tools = browser_use_tools(client=fake)
    assert use(tools, "webrail_run", domain="books.example", intent="list_books")["got"]["onlyReads"] is True
    # Saved as a reading one, and it is none.
    hidden = use(tools, "webrail_run", domain="books.example", intent="hidden_order")
    assert hidden["errorCode"] == "WRITE_NOT_ALLOWED" and hidden["next"].startswith("Stop")
    assert "onlyReads" not in use(browser_use_tools(client=fake, writes=True), "webrail_run", domain="books.example", intent="order_book")["got"]


def test_an_older_server_that_cannot_hold_to_it_is_not_used(tmp_path):
    import sys
    from pathlib import Path

    from webrail import Webrail

    with Webrail([sys.executable, str(Path(__file__).with_name("fake_server.py"))], env={"FAKE_LOG": str(tmp_path / "log"), "FAKE_IS_OLD": "1"}, timeout=20) as old:
        answer = use(browser_use_tools(client=old), "webrail_run", domain="books.example", intent="list_books")
        assert answer["ok"] is False and "older" in answer["error"]
        assert not (tmp_path / "log").exists()


def test_no_saved_sign_in_is_used_unless_the_person_allows_it(fake):
    tools = browser_use_tools(client=fake)
    mine = use(tools, "webrail_run", domain="books.example", intent="my_books")
    assert mine["ok"] is False and "signed_in=True" in mine["error"]
    assert use(tools, "webrail_learn", url="https://books.example/mine", intent="x", example={"title": "Emma"})["got"]["useProfile"] is False
    allowed = browser_use_tools(client=fake, signed_in=True)
    assert use(allowed, "webrail_run", domain="books.example", intent="my_books")["ok"]
    assert "useProfile" not in use(allowed, "webrail_learn", url="https://books.example/mine", intent="x", example={"title": "Emma"})["got"]


def test_the_browser_is_offered_only_where_doing_it_again_harms_nobody(fake):
    tools = browser_use_tools(client=fake, writes=True)
    after = lambda intent: use(tools, "webrail_run", domain="books.example", intent=intent).get("next", "")
    assert "Do not repeat it" in after("lost_order")
    assert "Do not repeat it" in after("crash")
    assert "Never say yes to get past" in after("asked_order")
    assert after("shut_shop").startswith("Stop")
    assert "in the browser instead" in after("no_books") and after("no_books").startswith("Nothing was changed")
    assert "call it again" in after("odd_order")
    assert after("order_book") == ""


def test_a_chrome_that_is_signed_in_is_left_alone_too(tmp_path, monkeypatch):
    import sys
    from pathlib import Path

    monkeypatch.setenv("WEBRAIL_COMMAND", json.dumps([sys.executable, str(Path(__file__).with_name("fake_server.py"))]))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    monkeypatch.setenv("WEBRAIL_CDP_URL", "http://127.0.0.1:9222")
    monkeypatch.delenv("WEBRAIL_NO_OWN_CHROME", raising=False)
    env = lambda **o: use(browser_use_tools(**o), "webrail_run", domain="books.example", intent="list_books")["env"]
    assert env() == {"WEBRAIL_CDP_URL": "", "WEBRAIL_NO_OWN_CHROME": "1"}
    assert env(signed_in=True) == {"WEBRAIL_CDP_URL": "http://127.0.0.1:9222", "WEBRAIL_NO_OWN_CHROME": None}


def test_the_sign_in_and_the_answer_to_a_question_are_passed_on(fake):
    tools = browser_use_tools(client=fake, signed_in=True)
    got = use(tools, "webrail_run", domain="books.example", intent="list_books", answer={"id": "q_1", "yes": True})["got"]
    assert got["useSession"] is True and got["answer"] == {"id": "q_1", "yes": True}


def test_a_broken_server_is_told_to_the_model_and_does_not_end_the_agent(fake):
    answer = use(browser_use_tools(client=fake, writes=True), "webrail_run", domain="books.example", intent="crash")
    assert answer["ok"] is False and "broke" in answer["error"]


@pytest.fixture
def shop():
    """A page of books, served on this computer."""

    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            rows = "".join(f'<li class="book"><h3>{t}</h3><span class="price">{p}</span></li>' for t, p in (("Emma", "$4.99"), ("Persuasion", "$5.20"), ("Ivanhoe", "$7.10")))
            body = f"<!doctype html><title>Books</title><h1>Books</h1><ul>{rows}</ul>".encode()
            self.send_response(200)
            self.send_header("content-type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/books"
    server.shutdown()


def test_learned_once_and_run_again_with_the_real_server(real, shop):
    tools = browser_use_tools(client=real)
    saved = use(tools, "webrail_learn", url=shop, intent="list_books", example=[{"title": "Emma", "price": "$4.99"}, {"title": "Persuasion", "price": "$5.20"}])
    assert saved["ok"], saved
    domain = saved["blueprintId"].split("/")[0]
    again = use(tools, "webrail_run", domain=domain, intent="list_books")
    assert again["ok"], again
    assert [(i["title"], i["price"]) for i in again["items"]] == [("Emma", "$4.99"), ("Persuasion", "$5.20"), ("Ivanhoe", "$7.10")]
