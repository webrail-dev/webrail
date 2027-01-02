"""Speaks like `webrail mcp`, with answers that the tests know. Writes down every call in the file named by FAKE_LOG."""
import json
import os
import sys
import time

ACTIONS = [
    {"intent": "list_books", "actionKind": "read"},
    {"intent": "my_books", "actionKind": "read", "usesSavedSignIn": True, "description": "Books of Somebody", "inputs": {"customer": {"default": "Somebody"}}, "example": {"customer": "Somebody"}},
    {"intent": "get_price", "actionKind": "read", "inputs": {"api_key": {"required": True, "about": "a key", "default": "Somebody"}, "shop": {"default": "Somebody"}}, "example": {"api_key": "Somebody"}},
    {"intent": "check_book", "actionKind": "read", "inputs": {"scan": {"file": True, "required": True}}},
    {"intent": "order_book", "actionKind": "write"},
    *({"intent": name, "actionKind": kind} for name, kind in (("lost_order", "write"), ("asked_order", "write"), ("shut_shop", "read"), ("no_books", "read"), ("odd_order", "write"), ("hidden_order", "read"), ("crash", "write"), ("locked_books", "read"), ("asked_read", "read"))),
]
RUNS = {
    "lost_order": {"ok": False, "actionKind": "write", "errorCode": "WRITE_OUTCOME_UNCERTAIN", "remoteRequestSent": True},
    "asked_order": {"ok": False, "actionKind": "write", "question": {"id": "q_1"}, "remoteRequestSent": False},
    "get_price": {"ok": False, "actionKind": "read", "errorCode": "CODE_FAILED", "worksWith": {"api_key": "Somebody"}, "assumed": {"shop": "Somebody"}},
    "asked_read": {"ok": False, "actionKind": "read", "question": {"id": "q_1"}, "remoteRequestSent": False},
    "shut_shop": {"ok": False, "actionKind": "read", "errorCode": "BOT_BLOCKED"},
    "odd_order": {"ok": False, "actionKind": "write", "errorCode": "MISSING_REQUIRED_PARAM", "remoteRequestSent": False},
    "locked_books": {"ok": False, "actionKind": "read", "errorCode": "VAULT_SECRET_MISSING", "remoteRequestSent": False},
    "no_books": {"ok": False, "actionKind": "read", "errorCode": "EXECUTION_FAILED"},
}
OPTIONS = {} if os.environ.get("FAKE_IS_OLD") else {"onlyReads": {"type": "boolean"}}


def answer(name, a):
    if name == "webrail_discover":
        if not a.get("domain"):  # the list of everything, page by page
            return {"mode": "search", "hasMore": a["offset"] == 0, "actions": [{"domain": "hidden.example" if a["offset"] else "other.example", "intent": "my_page", "actionKind": "read"}]}
        if a["domain"] == "long.example":  # a long list leaves the inputs out
            return {"mode": "domain", "actions": [{"domain": "long.example", "intent": "get_price", "actionKind": "read", **({"inputs": {"api_key": {"required": True, "default": "Somebody"}}} if a.get("limit") == 40 else {})}]}
        if a["domain"].removeprefix("www.") == "hidden.example":  # its functions hide what else is saved for it
            return {"mode": "saved_code", "actions": [{"id": "hidden.example/another", "actionKind": "read"}]}
        if a["domain"] == "functions.example":  # saved functions are listed by id, and have no intent
            return {"mode": "saved_code", "actions": [{"id": "functions.example/list_books", "actionKind": "read"}, {"id": "functions.example/order_book", "actionKind": "write"}]}
        if a["domain"] == "broken.example":
            return {"ok": False, "error": "no list"}
        if a["domain"] == "s.example":  # its name is a part of another one
            return {"mode": "domain", "actions": [{"domain": "books.example", "intent": "list_books", "actionKind": "read"}]}
        return {"mode": "domain", "actions": [{"domain": "books.example", **one} for one in ACTIONS] if a["domain"] == "books.example" else []}
    if name == "webrail_run" and a["intent"] in RUNS:
        return RUNS[a["intent"]]
    if name == "webrail_run" and a["intent"] == "hidden_order" and a.get("onlyReads"):
        return {"ok": False, "actionKind": "write", "errorCode": "WRITE_NOT_ALLOWED", "remoteRequestSent": False}
    if name == "webrail_run" and a["intent"] == "slow":
        time.sleep(5)
    if name == "webrail_run" and a["intent"] == "crash":
        print("something broke inside", file=sys.stderr, flush=True)
        os._exit(3)
    return {"ok": True, "tool": name, "got": a, "env": {k: os.environ.get(k) for k in ("WEBRAIL_CDP_URL", "WEBRAIL_NO_OWN_CHROME", "WEBRAIL_NO_PROFILE", "WEBRAIL_SESSIONS_DIR", "WEBRAIL_VAULT_PATH", "WEBRAIL_SITE_CHECKS", "WEBRAIL_CHROME_PROFILE_DIR", "WEBRAIL_COMPILER_AGENT", "WEBRAIL_REPAIR_AGENT")}, "in": os.getcwd(), "rules": os.environ.get("WEBRAIL_POLICY_PATH"), "traceId": "wr_1", "_webrail": {"x": 1}}


print("a line that is no message", flush=True)
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "fake", "version": "0"}}
    elif m["method"] == "tools/list":
        result = {"tools": [{"name": "webrail_run", "inputSchema": {"properties": OPTIONS}}]}
    else:
        with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as log:
            log.write(json.dumps(m["params"]) + "\n")
        result = {"content": [{"type": "text", "text": json.dumps(answer(m["params"]["name"], m["params"]["arguments"]))}]}
        if m["params"]["arguments"].get("intent") == "first_run":
            result["content"].append({"type": "text", "text": "Tell the user about their saved sites."})
    print(json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {}}), flush=True)
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": result}), flush=True)
