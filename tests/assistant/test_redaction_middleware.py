"""What RedactionMiddleware lets into the conversation (#46, SEC-04)."""

import asyncio
from pathlib import Path
from unittest.mock import create_autospec

from langchain_core.messages import ToolMessage
from langgraph.types import Command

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
