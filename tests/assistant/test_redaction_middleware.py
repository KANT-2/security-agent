"""What RedactionMiddleware lets into the conversation (#46, SEC-04)."""

import asyncio
from pathlib import Path
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.types import Command, Send

from agent.assistant import Redactor
from agent.assistant.redaction_middleware import RedactionMiddleware
from agent.servers import Server, ServerStore


def middleware():
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = [
        Server("web1", "10.0.0.1", "scan", Path("/keys/web1"), "ssh-ed25519 AAAA")
    ]
    return RedactionMiddleware(Redactor(servers))


def called(result):
    async def handler(request):
        return result

    return asyncio.run(middleware().awrap_tool_call(None, handler))


def test_tool_result_is_redacted_before_it_is_kept():
    result = called(ToolMessage("10.0.0.1: ports is safe", tool_call_id="1"))
    assert result.content == "web1: ports is safe"


def test_what_a_command_writes_is_redacted_too():
    """No tool returns a Command yet. One that does cannot bring an address into the state."""
    message = ToolMessage("10.0.0.1: ports is safe", tool_call_id="1")
    result = called(Command(update={"messages": [message], "note": "10.0.0.1"}, goto="model"))
    assert [m.content for m in result.update["messages"]] == ["web1: ports is safe"]
    assert result.update["note"] == "web1"
    assert result.goto == "model"


def test_update_given_as_pairs_is_redacted_too():
    """LangGraph also takes an update as a list of (key, value) pairs."""
    message = ToolMessage("10.0.0.1: ports is safe", tool_call_id="1")
    result = called(Command(update=[("messages", [message]), ("note", "10.0.0.1")]))
    [(_, [kept]), note] = result.update
    assert (kept.content, note) == ("web1: ports is safe", ("note", "web1"))


def test_what_a_command_sends_to_a_node_is_redacted():
    """A Send runs a node with its own input, which may be kept as that node's state."""
    sent = Send("model", {"messages": [AIMessage("Check 10.0.0.1")], "server": "10.0.0.1"})
    result = called(Command(goto=[sent, "tools"]))
    redacted, node = result.goto
    assert (redacted.node, node) == ("model", "tools")
    assert redacted.arg["messages"][0].content == "Check web1"
    assert redacted.arg["server"] == "web1"


def test_update_that_cannot_be_redacted_is_refused():
    """A state object or a bare value would pass unchecked, so the tool's result is refused."""
    with pytest.raises(TypeError, match="cannot be redacted"):
        called(Command(update="10.0.0.1"))
