"""Use webrail from Python through the local HTTP server. Standard library only.

    # Terminal 1
    export WEBRAIL_SIDECAR_TOKEN=choose-a-long-random-value
    npx -y webrail serve

    # Terminal 2, with the same WEBRAIL_SIDECAR_TOKEN
    python3 examples/python_sidecar.py
    python3 examples/python_sidecar.py app.example.com list_records   # runs signed in

For the signed-in run, sign in first with `npx -y webrail login https://app.example.com`.
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("WEBRAIL_SIDECAR_URL", "http://127.0.0.1:8787")
TOKEN = os.environ.get("WEBRAIL_SIDECAR_TOKEN", "")


def call(method, path, body=None):
    """Send one request and return the JSON answer. Failed runs also answer with JSON."""
    request = urllib.request.Request(
        BASE + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        return json.load(error)


def discover(domain):
    """List the saved actions of a site."""
    return call("GET", "/v1/discover?" + urllib.parse.urlencode({"domain": domain}))


def read(url):
    """Read any public page as structured text."""
    return call("POST", "/v1/read", {"url": url})


def run(domain, intent, params=None, use_session=False, limit=5):
    """Run a saved action. With use_session, use the sign-in saved for this site."""
    options = {"limit": limit}
    if use_session:
        options["useSession"] = True
    return call(
        "POST",
        "/v1/run",
        {"domain": domain, "intent": intent, "params": params or {}, "options": options},
    )


def main():
    if len(sys.argv) == 3:
        result = run(sys.argv[1], sys.argv[2], use_session=True)
        print(json.dumps(result, indent=2)[:2000])
        return 0 if result.get("ok") else 1

    found = discover("ridge.com")
    if not found.get("ok"):
        print(found.get("error"), file=sys.stderr)
        return 1
    print("Actions:", [action["intent"] for action in found["blueprints"]])

    result = run("ridge.com", "search_products", {"query": "wallet"}, limit=3)
    for item in result.get("items", []):
        print("Product:", item["title"], item["price"])

    page = read("https://en.wikipedia.org/wiki/HTTP")
    print("Page:", json.dumps(page)[:300])
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except urllib.error.URLError as error:
        sys.exit(f"Cannot reach {BASE} ({error.reason}). Start it with: npx -y webrail serve")
