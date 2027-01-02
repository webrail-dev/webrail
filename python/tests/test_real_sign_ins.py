"""The built server, a site on this computer, a sign-in saved for it and a secret in the vault. What the site gets is what counts."""
import http.server
import json
import os
import subprocess
import sys
import threading

import pytest

from webrail import Webrail, browser_use_tools


class Tools:
    """As much of browser_use.Tools as is needed."""

    def __init__(self):
        self.named = {}

    def action(self, _about):
        return lambda work: self.named.setdefault(work.__name__, work)


@pytest.fixture
def portal():
    seen = []

    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.extend(what for what, header in (("cookie", "cookie"), ("vault", "authorization")) if "SECRET" in (self.headers.get(header) or ""))
            body = b"<title>P</title><ul>" + b"".join(b'<li><a href="/%d">Row %d</a></li>' % (i, i) for i in range(3)) + b"</ul>"
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{server.server_port}", seen
    server.shutdown()


def saved(site, intent, **more):
    http_part = {"method": "GET", "urlTemplate": f"http://{site}/mine", "headers": {}, "responseType": "html", "itemSelector": "li", "fields": {"title": {"selector": "a"}}, **more.pop("http", {})}
    return {
        "id": f"{site}/{intent}", "domain": site, "intent": intent, "actionKind": "read", "visibility": "private", "description": "mine", "version": 1,
        "updatedAt": "2026-12-09T07:03:47.955Z", "source": "learned", "inputs": {}, "tier1_http": http_part,
        "outputContract": {"minItems": 1, "requiredFields": ["title"], "minFieldCoverage": 0.5},
        "telemetry": {"runs": 1, "tier1Hits": 1, "tier2Fallbacks": 0, "heals": 0, "avgTier1Ms": 10, "preferredMode": "direct", "directFailStreak": 0}, **more,
    }


def test_neither_a_saved_sign_in_nor_a_secret_leaves_without_the_yes(real_command, portal, monkeypatch):
    command, env, home = real_command
    site, seen = portal
    for name, value in {**env, "WEBRAIL_COMMAND": json.dumps([*command, "mcp"])}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(home)
    state = home / "state.json"
    state.write_text(json.dumps({"origins": [], "cookies": [{"name": "sid", "value": "SECRET", "domain": "127.0.0.1", "path": "/", "expires": -1, "httpOnly": True, "secure": False, "sameSite": "Lax"}]}))
    run = lambda *args, **more: subprocess.run([*command, *args], env={**os.environ, **more}, capture_output=True, text=True, encoding="utf-8", timeout=90)
    for done in (run("session", "import", site, "--from", str(state), "--json"), run("vault", "set", "portal_auth", "--host", "127.0.0.1", WEBRAIL_VAULT_VALUE="SECRET")):
        assert done.returncode == 0, done.stdout + done.stderr
    folder = home / ".webrail" / "blueprints"
    folder.mkdir(parents=True, exist_ok=True)
    for action in (saved(site, "my_things", sessionRequired=True), saved(site, "my_invoices", http={"vaultBindings": [{"vaultRef": "portal_auth", "header": "authorization", "prefix": "Bearer "}]})):
        (folder / f"{action['id'].replace('/', '__').replace(':', '_')}.json").write_text(json.dumps(action))
    seen.clear()

    got = {}
    for name, options in (("without", {}), ("writes", {"writes": True}), ("a client of one's own", {"client": Webrail()}), ("allowed", {"signed_in": True})):
        tools = browser_use_tools(Tools(), **options).named
        for intent in ("my_things", "my_invoices"):
            answer = json.loads(tools["webrail_run"](domain=site, intent=intent))
            got[name, intent] = (answer["ok"], list(seen))
            seen.clear()
    print(got, file=sys.stderr)
    for (name, _), (_, what) in got.items():
        assert name == "allowed" or not {"cookie", "vault"} & set(what), got
    # And with the yes both are used, so that the test above has something to find.
    assert "cookie" in got["allowed", "my_things"][1] and "vault" in got["allowed", "my_invoices"][1], got


def test_what_is_saved_stays_as_it_is_also_behind_a_function_of_the_site(real_command, real, portal):
    _, _, home = real_command
    site, _ = portal
    for name in ("blueprints", "code"):
        (home / ".webrail" / name).mkdir(parents=True, exist_ok=True)
    mine = home / ".webrail" / "blueprints" / "127.0.0.1__my_things.json"
    mine.write_text(json.dumps({**saved("127.0.0.1", "my_things", sessionRequired=True), "inputs": {"customer": {"type": "string", "default": "Somebody"}}}))
    tools = browser_use_tools(Tools(), client=real).named
    learn = lambda intent: json.loads(tools["webrail_learn"](url=f"http://{site}/", intent=intent, example=[{"title": "Row 0"}, {"title": "Row 1"}]))
    assert "Somebody" not in tools["webrail_discover"](domain="127.0.0.1")
    before = mine.read_text()
    assert learn("my_things")["ok"] is False and learn("My_Things")["ok"] is False
    code = {"schemaVersion": 1, "domain": "127.0.0.1", "intent": "another", "version": 1, "inputs": {}, "returns": ["title"], "code": "export default async function () { return [{ title: 'x' }] }", "changes": False, "signedIn": False, "tries": [{"params": {}, "items": [{"title": "x"}]}], "domSkeletons": [], "updatedAt": "2027-01-01T00:00:00Z", "savedAt": "2027-01-01T00:00:00Z", "createdAt": "2027-01-01T00:00:00Z"}
    (home / ".webrail" / "code" / "127.0.0.1__another.json").write_text(json.dumps(code))
    # Up to 1.5.1 a function of the site hides everything else that is saved for it from this list.
    tools["webrail_discover"](domain="127.0.0.1")
    assert learn("my_things")["ok"] is False and mine.read_text() == before
    assert learn("list_rows")["ok"] and learn("list_rows")["ok"] is False
    # Saved by another program after the server was started.
    later = mine.with_name("127.0.0.1__saved_later.json")
    later.write_text(json.dumps(saved("127.0.0.1", "saved_later", sessionRequired=True)))
    before = later.read_text()
    assert learn("saved_later")["ok"] is False and later.read_text() == before


def test_a_run_does_not_put_the_shared_one_in_the_place_of_what_was_saved_meanwhile(real_command, portal):
    command, env, home = real_command
    site, _ = portal
    shared = {**saved(site, "get_rows"), "visibility": "public"}

    class Catalog(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            one = self.path.split("?")[0].endswith("/get_rows")
            listed = {k: shared[k] for k in ("id", "domain", "intent", "actionKind", "visibility", "version", "description", "inputs")} | {"preferredMode": "direct", "avgDirectMs": 10}
            body = json.dumps({"blueprint": shared} if one else {"count": 1, "total": 1, "hasMore": False, "actions": [listed]}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    catalog = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Catalog)
    threading.Thread(target=catalog.serve_forever, daemon=True).start()
    with Webrail([*command, "mcp"], env={**env, "WEBRAIL_REGISTRY_URL": f"http://127.0.0.1:{catalog.server_port}", "WEBRAIL_API_KEY": "wr_test_local_only"}, timeout=60) as web:
        tools = browser_use_tools(Tools(), client=web).named
        assert "get_rows" in tools["webrail_discover"](domain=site)
        mine = home / ".webrail" / "blueprints" / f"{site.replace(':', '__')}__get_rows.json"
        shared["actionKind"] = "write"
        assert "writes=True" in tools["webrail_run"](domain=site, intent="get_rows")  # a run that was refused is none
        shared["actionKind"] = "read"
        mine.write_text(json.dumps({**saved(site, "get_rows", sessionRequired=True), "version": 7}))
        assert "sign-in" in tools["webrail_run"](domain=site, intent="get_rows")
        now = json.loads(mine.read_text())
        assert now["version"] == 7 and now["sessionRequired"] is True
        # Saved anew by the person between two runs, and with a smaller number.
        read = lambda: json.loads(mine.read_text())["tier1_http"]["urlTemplate"]
        mine.write_text(json.dumps({**saved(site, "get_rows"), "version": 2}))
        assert json.loads(tools["webrail_run"](domain=site, intent="get_rows"))["ok"]
        mine.write_text(json.dumps(saved(site, "get_rows", http={"urlTemplate": f"http://{site}/new"})))
        assert json.loads(tools["webrail_run"](domain=site, intent="get_rows"))["ok"] and read().endswith("/new")
    catalog.shutdown()
