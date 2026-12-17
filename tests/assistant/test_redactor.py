from pathlib import Path
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from agent.assistant import Redactor
from agent.servers import Server, ServerStore


@pytest.fixture
def redactor():
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = [
        Server("web1", "10.0.0.1", "scan", Path("/keys/web1"), "ssh-ed25519 AAAA"),
        Server("db1", "db1.corp.example", "scan", Path("/keys/db1"), "ssh-ed25519 BBBB"),
        Server("v6", "fd00::1", "scan", Path("/keys/v6"), "ssh-ed25519 CCCC"),
    ]
    return Redactor(servers)


def test_addresses_become_server_names(redactor):
    """In every kind of message, including tool results."""
    call = {"name": "scan_server", "args": {"server": "10.0.0.1"}, "id": "1", "type": "tool_call"}
    messages = [
        SystemMessage([{"type": "text", "text": "Known: 10.0.0.1 and DB1.Corp.Example."}]),
        HumanMessage("Is scan@10.0.0.1:22 safe? Compare with [fd00::1]."),
        AIMessage(
            "Scanning 10.0.0.1.",
            tool_calls=[call],
            additional_kwargs={
                "tool_calls": [{"function": {"arguments": '{"server": "10.0.0.1"}'}}]
            },
        ),
        ToolMessage("ssh to db1.corp.example failed", tool_call_id="1"),
    ]

    system, human, ai, tool = redactor.redact(messages)

    assert system.content == [{"type": "text", "text": "Known: web1 and db1."}]
    assert human.content == "Is scan@web1:22 safe? Compare with [v6]."
    assert ai.content == "Scanning web1."
    assert ai.tool_calls[0]["args"] == {"server": "web1"}
    assert ai.additional_kwargs["tool_calls"][0]["function"]["arguments"] == '{"server": "web1"}'
    assert tool.content == "ssh to db1 failed"
    assert (tool.tool_call_id, ai.id) == ("1", messages[2].id)
    # Copies: the conversation itself keeps what was said.
    assert messages[1].content == "Is scan@10.0.0.1:22 safe? Compare with [fd00::1]."


@pytest.mark.parametrize(
    "text",
    ["10.0.0.15", "110.0.0.1", "10.0.0.1.5", "api.db1.corp.example", "db1.corp.example-old"],
)
def test_other_addresses_that_contain_one_are_kept(redactor, text):
    [message] = redactor.redact([HumanMessage(text)])
    assert message.content == text


def test_no_registered_servers_changes_nothing():
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = []
    message = HumanMessage("Is 10.0.0.1 safe?")
    assert Redactor(servers).redact([message]) == [message]
    assert Redactor(servers).redact_value({"a": ["10.0.0.1"]}) == {"a": ["10.0.0.1"]}


def test_values_kept_besides_messages_are_redacted_too(redactor):
    """#46: such as the user's answers to a question, which are kept with the conversation."""
    answers = {"q1": ["10.0.0.1", "other"], "q2": {"host": "DB1.corp.example"}, "q3": None}
    assert redactor.redact_value(answers) == {
        "q1": ["web1", "other"],
        "q2": {"host": "db1"},
        "q3": None,
    }
    assert answers["q1"] == ["10.0.0.1", "other"]


def test_redacting_again_changes_nothing():
    """With names and addresses apart, as registration keeps them, a second pass is a no-op.

    Messages are redacted when they enter the conversation and again before each model call.
    """
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = [
        Server("app.internal", "10.0.0.7", "scan", Path("/keys/app"), "ssh-ed25519 AAAA"),
        Server("db1", "db.corp.example", "scan", Path("/keys/db1"), "ssh-ed25519 BBBB"),
    ]
    redactor = Redactor(servers)
    once = redactor.redact([HumanMessage("Check 10.0.0.7 and db.corp.example")])
    assert once[0].content == "Check app.internal and db1"
    assert redactor.redact(once) == once


def test_a_fixed_replacement_hides_the_server_names_too(redactor):
    """AGT-05: a task's model sees neither the address nor the name of a server."""
    hidden = redactor.replacing_with("a registered server")
    [message] = hidden.redact([HumanMessage("Found on 10.0.0.1 and DB1.Corp.Example")])
    assert message.content == "Found on a registered server and a registered server"
    assert hidden.redact_value({"note": "scan@fd00::1"}) == {"note": "scan@a registered server"}
    assert hidden.redact([message]) == [message], "a second pass changes nothing"
    assert redactor.redact_value("10.0.0.1") == "web1", "the original keeps names"
