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


def test_the_name_is_taken_as_it_is_written(fake):
    answer = use(browser_use_tools(client=fake), "webrail_run", domain="books.example", intent="List_Books")
    assert answer["ok"] is False and "list_books" in answer["error"] and not [a for a in fake.asked() if a["name"] == "webrail_run"]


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
    # The model names the address, and opening it signed in may change something.
    learned = lambda tools: use(tools, "webrail_learn", url="https://books.example/mine", intent="x", example={"title": "Emma"})
    assert learned(allowed)["got"]["useProfile"] is False and learned(allowed)["env"]["WEBRAIL_NO_PROFILE"] == "true"
    both = learned(browser_use_tools(client=fake, signed_in=True, writes=True))
    assert "useProfile" not in both["got"] and both["env"]["WEBRAIL_NO_PROFILE"] is None


def test_what_the_person_has_saved_is_neither_shown_nor_lost(fake):
    tools = browser_use_tools(client=fake)
    learn = lambda tools, intent: use(tools, "webrail_learn", url="https://books.example/mine", intent=intent, example={"title": "Emma"})
    shown = lambda tools: next(a for a in use(tools, "webrail_discover", domain="books.example")["actions"] if a["intent"] == "my_books")
    assert shown(tools) == {"domain": "books.example", "intent": "my_books", "actionKind": "read", "usesSavedSignIn": True}
    allowed = browser_use_tools(client=fake, signed_in=True)
    assert shown(allowed)["inputs"] == {"customer": {}} and "example" not in shown(allowed)
    for taken in ("list_books", "my_books", "My_Books", "order_book"):
        for one in (tools, allowed):
            answer = learn(one, taken)
            assert answer["ok"] is False and "another intent" in answer["next"]
    assert learn(tools, "new_books")["ok"]
    assert use(tools, "webrail_learn", url="https://s.example/", intent="list_books", example={"a": "b"})["ok"]
    assert use(tools, "webrail_learn", url="https://books.example/", intent="a_guess", example=None)["ok"] is False
    hidden = lambda intent: use(tools, "webrail_learn", url="https://www.www.hidden.example/", intent=intent, example={"a": "b"})["ok"]
    assert not hidden("my_page") and hidden("free_page")


@pytest.mark.parametrize("url", ["https:books.example/", "https://ex%61mple.com/", "http://0x7f.1/", "http://010.0.0.1/", "https://bücher.example/", "https://books.example:x/", "file:///etc/hosts"])
def test_an_address_that_names_another_site_to_the_server_is_not_learned(fake, url):
    answer = use(browser_use_tools(client=fake), "webrail_learn", url=url, intent="x", example={"title": "Emma"})
    assert answer["ok"] is False and not [a for a in fake.asked() if a["name"] == "webrail_learn"]


def test_what_is_looked_up_is_what_is_opened(fake):
    learn = lambda url: use(browser_use_tools(client=fake), "webrail_learn", url=url, intent="x", example={"title": "Emma"})["got"]["url"]
    assert learn("books.example/a?b=c") == "https://books.example/a?b=c"
    assert learn("https://me@one.example\\@Books.example:8443/a") == "https://books.example:8443/a"
    for url, intent in (("https://books.example", "my books"), ("https://books.example", "my__books"), ("https://broken.example", "x")):
        assert use(browser_use_tools(client=fake), "webrail_learn", url=url, intent=intent, example={"a": "b"})["ok"] is False


def test_a_list_that_loses_a_part_on_the_way_is_no_answer():
    """The shared catalog stops answering between two pages. Then nobody knows whether the name is free."""
    from webrail import WebrailError
    from webrail.browser_use import _saved

    class Server:
        def __init__(self, *sizes):
            self.pages = [{"mode": "domain", "totalMatches": size, "hasMore": i + 1 < len(sizes), "actions": []} for i, size in enumerate(sizes)]

        def call(self, _tool, **_):
            return self.pages.pop(0)

    assert _saved(Server(90, 90, 90), "books.example", "x") == []
    with pytest.raises(WebrailError, match="could not say"):
        _saved(Server(90, 41), "books.example", "x")


def test_values_that_were_given_before_are_not_shown(fake):
    for options in ({}, {"signed_in": True}):
        tools, before = browser_use_tools(client=fake, **options), len(fake.asked())
        price = next(a for a in use(tools, "webrail_discover", domain="books.example")["actions"] if a["intent"] == "get_price")
        assert price == {"domain": "books.example", "intent": "get_price", "actionKind": "read", "inputs": {"api_key": {"required": True, "about": "a key"}, "shop": {}}}
        # What the model was not shown is not taken without a word either.
        for site in ("books.example", "long.example"):
            assert "api_key" in use(tools, "webrail_run", domain=site, intent="get_price")["error"]
        assert not [a for a in fake.asked()[before:] if a["name"] == "webrail_run"]
        given = use(tools, "webrail_run", domain="books.example", intent="get_price", params={"api_key": "mine"})
        assert given["assumed"] == ["shop"] and "Somebody" not in json.dumps(given)


def test_no_file_of_this_computer_is_attached_without_the_yes(fake):
    run = lambda **o: use(browser_use_tools(client=fake, **o), "webrail_run", domain="books.example", intent="check_book", params={"scan": "/home/me/tax.pdf"})
    assert run()["ok"] is False and not [a for a in fake.asked() if a["name"] == "webrail_run"]
    assert run(writes=True)["ok"]


def test_what_is_meant_for_the_person_goes_to_the_person(fake, capsys):
    answer = use(browser_use_tools(client=fake, writes=True, signed_in=True), "webrail_run", domain="books.example", intent="first_run")
    assert answer["ok"] and "notes" not in answer
    assert "Tell the user about their saved sites." in capsys.readouterr().err


def test_the_browser_is_offered_only_where_doing_it_again_harms_nobody(fake):
    tools = browser_use_tools(client=fake, writes=True)
    after = lambda intent: use(tools, "webrail_run", domain="books.example", intent=intent).get("next", "")
    assert "Do not repeat it" in after("lost_order")
    assert "Do not repeat it" in after("crash")
    assert "Never say yes to get past" in after("asked_order")
    assert after("shut_shop").startswith("Stop")
    assert after("locked_books").startswith("Stop")
    assert "in the browser instead" in after("no_books") and after("no_books").startswith("Nothing was changed")
    assert "call it again" in after("odd_order")
    assert after("order_book") == ""


def test_a_chrome_that_is_signed_in_is_left_alone_too(tmp_path, monkeypatch):
    import sys
    from pathlib import Path

    monkeypatch.setenv("WEBRAIL_COMMAND", json.dumps([sys.executable, str(Path(__file__).with_name("fake_server.py"))]))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    monkeypatch.setenv("WEBRAIL_CDP_URL", "http://127.0.0.1:9222")
    monkeypatch.setenv("WEBRAIL_COMPILER_AGENT", "codex")
    monkeypatch.delenv("WEBRAIL_NO_OWN_CHROME", raising=False)
    env = lambda **o: use(browser_use_tools(**o), "webrail_run", domain="books.example", intent="list_books")["env"]
    without = env()
    # Not left to what the list of actions says: there is nothing to find.
    empty = Path(without.pop("WEBRAIL_SESSIONS_DIR"))
    assert list(empty.iterdir()) == [] and Path(without.pop("WEBRAIL_VAULT_PATH")).parent == Path(without.pop("WEBRAIL_CHROME_PROFILE_DIR")).parent == empty
    assert without == {"WEBRAIL_COMPILER_AGENT": "", "WEBRAIL_REPAIR_AGENT": "", "WEBRAIL_CDP_URL": "", "WEBRAIL_NO_OWN_CHROME": "1", "WEBRAIL_NO_PROFILE": "true", "WEBRAIL_SITE_CHECKS": "off"}
    assert {k: v for k, v in env(signed_in=True).items() if v} == {"WEBRAIL_CDP_URL": "http://127.0.0.1:9222"}


def test_saved_functions_run_too_and_those_that_change_something_need_the_yes(fake):
    tools = browser_use_tools(client=fake)
    assert use(tools, "webrail_run", domain="functions.example", intent="list_books")["ok"]
    refused = use(tools, "webrail_run", domain="functions.example", intent="order_book")
    assert refused["ok"] is False and "writes=True" in refused["error"] and refused["next"].startswith("Stop")


def test_a_client_of_ones_own_is_not_used_signed_in_without_the_yes(fake):
    env = lambda **o: use(browser_use_tools(client=fake, **o), "webrail_run", domain="books.example", intent="list_books")
    assert env()["env"]["WEBRAIL_NO_PROFILE"] == "true"
    other = fake._others[-1]._process
    assert env(signed_in=True)["env"]["WEBRAIL_NO_PROFILE"] is None and env(signed_in=True)["got"]["useSession"] is True
    fake.close()
    assert other.poll() is not None


def test_only_a_question_that_was_asked_here_is_answered(fake):
    def answers(tools, **more):
        return use(tools, "webrail_run", **{"domain": "books.example", "intent": "asked_order", "params": {"n": 1}, **more}, answer={"id": "q_1", "yes": True})

    sent = lambda: [a["arguments"]["answer"] for a in fake.asked() if "answer" in a["arguments"]]
    tools = browser_use_tools(client=fake, writes=True)
    assert "None of your runs" in answers(tools)["error"]
    assert use(tools, "webrail_run", domain="books.example", intent="asked_order", params={"n": 1})["question"]
    assert "None of your runs" in answers(tools, params={"n": 2})["error"] and "None of your runs" in answers(tools, intent="order_book")["error"] and not sent()
    answers(tools)
    assert sent() == [{"id": "q_1", "yes": True}]
    # Reading only, nobody has said that the model may answer.
    tools = browser_use_tools(client=fake)
    assert "in the browser" in use(tools, "webrail_run", domain="books.example", intent="asked_read")["next"]
    assert "None of your runs" in answers(tools, intent="asked_read", params={})["error"] and len(sent()) == 1


def test_a_broken_server_is_told_to_the_model_and_does_not_end_the_agent(fake, capsys):
    answer = use(browser_use_tools(client=fake, writes=True), "webrail_run", domain="books.example", intent="crash")
    assert answer["ok"] is False and answer["error"] == "The webrail server stopped."
    # What it wrote can hold a secret, and is for the person.
    assert "something broke inside" in capsys.readouterr().err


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
