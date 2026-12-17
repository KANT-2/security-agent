import asyncio
import json

import httpx
import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_openai import ChatOpenAI
from langgraph.errors import GraphInterrupt
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.types import Command

from agent.assistant.tool_outcome import EMPTY_RESULT, ToolOutcome
from agent.assistant.tool_result_middleware import ToolResultMiddleware

CALL = {"name": "list_servers", "args": {}, "id": "call_1", "type": "tool_call"}


def through(result):
    """What the middleware makes of a tool's result, or of the exception the tool raised."""

    async def handler(request):
        if isinstance(result, BaseException):
            raise result
        return result

    request = ToolCallRequest(tool_call=CALL, tool=None, state={}, runtime=None)
    return asyncio.run(ToolResultMiddleware().awrap_tool_call(request, handler))


def result(content, status="success"):
    return ToolMessage(content, tool_call_id="call_1", name="list_servers", status=status)


@pytest.mark.parametrize("content", [[], "", "[]", "{}", "null", "  "])
def test_an_empty_result_is_said_in_words(content):
    made = through(result(content))
    assert (made.content, made.status) == (EMPTY_RESULT, "success")
    assert ToolOutcome.of(made) is ToolOutcome.EMPTY


def test_a_list_of_strings_becomes_json_text():
    made = through(result(["web1", "db1"]))
    assert made.content == '["web1", "db1"]'
    assert ToolOutcome.of(made) is ToolOutcome.DONE


def test_a_result_with_content_is_left_as_it_is():
    blocks = [{"type": "text", "text": "web1: ok"}]
    assert through(result("web1: ok")).content == "web1: ok"
    assert through(result(blocks)).content == blocks


def test_a_failure_keeps_its_reason_or_says_it_gave_none():
    rejected = through(result("Rejected: Unknown server 'x'", status="error"))
    assert (rejected.content, rejected.status) == ("Rejected: Unknown server 'x'", "error")
    silent = through(result([], status="error"))
    assert (silent.content, silent.status) == ("Failed: the tool gave no reason.", "error")
    assert ToolOutcome.of(rejected) is ToolOutcome.of(silent) is ToolOutcome.FAILED


def test_an_unexpected_error_fails_the_call_with_its_type_only(caplog):
    """The message may hold an address or connection details (SEC-04)."""
    made = through(RuntimeError("could not reach db.internal:5432"))
    assert made.content == (
        "Failed: the tool stopped with an error (RuntimeError). Its result is unknown."
    )
    assert (made.status, made.tool_call_id, made.name) == ("error", "call_1", "list_servers")
    assert "RuntimeError" in caplog.text
    assert "db.internal" not in caplog.text + made.text


def test_a_question_to_the_user_and_a_command_pass_through():
    with pytest.raises(GraphInterrupt):
        through(GraphInterrupt())
    command = Command(update={"messages": []})
    assert through(command) is command


def test_outcome_of_results_kept_before_this_change():
    """Old conversations kept an empty list, and still show it as empty."""
    assert ToolOutcome.of(result([])) is ToolOutcome.EMPTY
    assert ToolOutcome.of(result("web1")) is ToolOutcome.DONE


@pytest.mark.parametrize("responses", [False, True], ids=["chat completions", "responses"])
def test_openai_is_sent_each_result_as_text(responses):
    """GPT was sent an empty list for list_servers, read it as {} and said the tool did not answer.

    The requests are those of langchain-openai, caught before they leave this computer.
    """
    sent = []

    def answer(request):
        sent.append(json.loads(request.content))
        return httpx.Response(400, json={"error": {"message": "caught", "type": "test"}})

    client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    model = ChatOpenAI(
        model="gpt-test",
        api_key="test",
        max_retries=0,
        use_responses_api=responses,
        http_async_client=client,
    )
    calls = [{**CALL, "id": f"call_{n}"} for n in (1, 2, 3)]
    made = [through(result(content)) for content in ([], ["web1", "db1"], "web1: ok")]
    made = [
        m.model_copy(update={"tool_call_id": c["id"]}) for m, c in zip(made, calls, strict=True)
    ]
    messages = [HumanMessage("List"), AIMessage("", tool_calls=calls), *made]
    with pytest.raises(Exception, match="caught"):
        asyncio.run(model.ainvoke(messages))

    [body] = sent
    if responses:
        outputs = [i["output"] for i in body["input"] if i.get("type") == "function_call_output"]
    else:
        outputs = [m["content"] for m in body["messages"] if m["role"] == "tool"]
    assert outputs == [EMPTY_RESULT, '["web1", "db1"]', "web1: ok"]
