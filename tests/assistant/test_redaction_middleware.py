"""What RedactionMiddleware lets into the conversation (#46, SEC-04)."""

import asyncio
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.types import Command, Overwrite, Send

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

    request = SimpleNamespace(tool_call={"id": "call-1", "name": "scan", "args": {}})
    return asyncio.run(middleware().awrap_tool_call(request, handler))


def assert_refused(result, kind):
    """The call gets an error ToolMessage, so the turn goes on and nothing is kept."""
    assert isinstance(result, ToolMessage)
    assert (result.tool_call_id, result.name, result.status) == ("call-1", "scan", "error")
    assert f"{kind} cannot be redacted" in result.content
    assert "10.0.0.1" not in result.content


@dataclass
class State:
    note: str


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


def test_tuples_are_redacted_inside():
    """A message can be given as a (role, content) tuple."""
    result = called(Command(update={"messages": [("tool", "10.0.0.1: ports is safe")]}))
    assert result.update["messages"] == [("tool", "web1: ports is safe")]


def test_overwrite_is_redacted_inside():
    """Overwrite replaces the messages instead of adding to them, and is kept as it is."""
    message = ToolMessage("10.0.0.1: ports open", tool_call_id="1")
    result = called(Command(update={"messages": Overwrite([message, ("tool", "10.0.0.1")])}))
    kept = result.update["messages"]
    assert isinstance(kept, Overwrite)
    assert kept.value[0].content == "web1: ports open"
    assert kept.value[1] == ("tool", "web1")


def test_keys_are_redacted_too():
    """An address can be a key, such as notes kept by server, in what is written or sent."""
    result = called(
        Command(
            update={"notes": {"10.0.0.1": "ports open", "web2": "ok"}},
            goto=Send("model", {"10.0.0.1": 1, "messages": []}),
        )
    )
    assert result.update == {"notes": {"web1": "ports open", "web2": "ok"}}
    assert result.goto.arg == {"web1": 1, "messages": []}


def test_channel_names_are_kept():
    """The keys of an update name the graph's channels, which hold no address."""
    result = called(Command(update={"messages": [], "note": "10.0.0.1"}))
    assert list(result.update) == ["messages", "note"]


def test_keys_that_name_the_same_server_are_refused():
    """Keeping either would drop the other's value unseen."""
    result = called(Command(update={"notes": {"10.0.0.1": "ports open", "web1": "ok"}}))
    assert isinstance(result, ToolMessage)
    assert result.status == "error"
    assert "Two keys of a dict name the same server once redacted" in result.content
    assert "10.0.0.1" not in result.content


def test_plain_values_are_kept():
    result = called(Command(update={"count": 3, "ratio": 0.5, "done": True, "none": None}))
    assert result.update == {"count": 3, "ratio": 0.5, "done": True, "none": None}


@pytest.mark.parametrize(
    ("update", "kind"),
    [
        ("10.0.0.1", "Command update of type str"),
        (State("10.0.0.1"), "Command update of type State"),
        ({"note": State("10.0.0.1")}, "value of type State"),
        ({"messages": Overwrite([State("10.0.0.1")])}, "value of type State"),
        ([("note", (1, State("10.0.0.1")))], "value of type State"),
        ({"notes": {("web1", "10.0.0.1"): "ok"}}, "key of type tuple"),
        ({"notes": {1: "10.0.0.1"}}, "key of type int"),
    ],
)
def test_update_that_cannot_be_redacted_is_refused(update, kind):
    """A state object or a bare value would pass unchecked, so the tool's result is refused."""
    assert_refused(called(Command(update=update)), kind)


def test_send_that_cannot_be_redacted_is_refused():
    """What update refuses is refused in a Send too."""
    result = called(Command(goto=[Send("model", State("10.0.0.1")), "tools"]))
    assert_refused(result, "value of type State")
