"""A whole run of a Browser Use agent with a hidden browser. The model is a stand-in that costs nothing: it calls
webrail_run and gives back what it got. Set WEBRAIL_TEST_AGENT=1 to run it (needs Chrome)."""

import json
import os

import pytest

pytest.importorskip("browser_use", reason="pip install 'webrail[browser-use]'")
if not os.environ.get("WEBRAIL_TEST_AGENT"):
    pytest.skip("set WEBRAIL_TEST_AGENT=1", allow_module_level=True)

from browser_use import Agent, Browser
from pydantic_ai.messages import ModelResponse, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import FunctionModel

from webrail import browser_use_tools


def test_an_agent_runs_a_saved_action(fake):
    offered = []

    def model(messages, info):
        offered[:] = [t.name for t in info.function_tools] + [t.name for t in info.output_tools]
        returned = [p for m in messages for p in m.parts if isinstance(p, ToolReturnPart) and p.tool_name == "webrail_run"]
        if not returned:
            return ModelResponse(parts=[ToolCallPart("webrail_run", {"domain": "books.example", "intent": "list_books", "params": {"q": "emma"}})])
        return ModelResponse(parts=[ToolCallPart("finish", {"result": json.dumps(json.loads(returned[-1].content)["got"]["params"])})])

    agent = Agent("List the books", llm=FunctionModel(model), browser=Browser("chromium", headless=True), tools=browser_use_tools(client=fake), judge=False)
    result = agent.run_sync()
    assert {"webrail_discover", "webrail_run", "webrail_read", "webrail_learn"} <= set(offered)
    assert json.loads(result.final_result()) == {"q": "emma"}
