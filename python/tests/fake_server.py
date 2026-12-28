"""Speaks like `webrail mcp`, with answers that the tests know. Writes down every call in the file named by FAKE_LOG."""
import json
import os
import sys
import time

ACTIONS = [
    {"intent": "list_books", "actionKind": "read"},
    {"intent": "my_books", "actionKind": "read", "usesSavedSignIn": True},
    {"intent": "order_book", "actionKind": "write"},
    *({"intent": name, "actionKind": kind} for name, kind in (("lost_order", "write"), ("asked_order", "write"), ("shut_shop", "read"), ("no_books", "read"), ("odd_order", "write"), ("hidden_order", "read"), ("crash", "write"))),
]
RUNS = {
    "lost_order": {"ok": False, "actionKind": "write", "errorCode": "WRITE_OUTCOME_UNCERTAIN", "remoteRequestSent": True},
    "asked_order": {"ok": False, "actionKind": "write", "question": {"id": "q_1"}, "remoteRequestSent": False},
    "shut_shop": {"ok": False, "actionKind": "read", "errorCode": "BOT_BLOCKED"},
    "odd_order": {"ok": False, "actionKind": "write", "errorCode": "MISSING_REQUIRED_PARAM", "remoteRequestSent": False},
    "no_books": {"ok": False, "actionKind": "read", "errorCode": "EXECUTION_FAILED"},
}
OPTIONS = {} if os.environ.get("FAKE_IS_OLD") else {"onlyReads": {"type": "boolean"}}


def answer(name, a):
    if name == "webrail_discover":
        return {"actions": ACTIONS if a["domain"] == "books.example" else []}
    if name == "webrail_run" and a["intent"] in RUNS:
        return RUNS[a["intent"]]
    if name == "webrail_run" and a["intent"] == "hidden_order" and a.get("onlyReads"):
        return {"ok": False, "actionKind": "write", "errorCode": "WRITE_NOT_ALLOWED", "remoteRequestSent": False}
    if name == "webrail_run" and a["intent"] == "slow":
        time.sleep(5)
    if name == "webrail_run" and a["intent"] == "crash":
        print("something broke inside", file=sys.stderr, flush=True)
        os._exit(3)
    return {"ok": True, "tool": name, "got": a, "env": {k: os.environ.get(k) for k in ("WEBRAIL_CDP_URL", "WEBRAIL_NO_OWN_CHROME")}, "traceId": "wr_1", "_webrail": {"x": 1}}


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
    print(json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {}}), flush=True)
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": result}), flush=True)
