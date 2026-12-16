"""Conversations kept in Postgres (#46), with the checkpointer the web server uses."""

import asyncio
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from agent.assistant import (
    Assistant,
    ConversationHistory,
    Redactor,
    build_tools,
    model_failure_middleware,
)
from agent.assistant import tools as tools_module
from agent.checks import CheckStore
from agent.probes import FactCatalog
from agent.results import CheckResult, Status
from agent.scan import Scanner
from agent.servers import ServerStore

CONFIG = {"configurable": {"thread_id": "t1", "checkpoint_ns": ""}}


def run(coroutine):
    """psycopg cannot run async on Windows' default event loop, so tests pick the selector one."""
    with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
        return runner.run(coroutine)


@pytest.fixture
def scanner():
    return create_autospec(Scanner, instance=True)


@pytest.fixture
def start(scanner, monkeypatch):
    """Start an assistant on a checkpointer. The redactor names web1 for its address."""
    redactor = create_autospec(Redactor, instance=True)
    redactor.redact.side_effect = lambda messages: [
        m.model_copy(update={"content": m.content.replace("10.0.0.1", "web1")}) for m in messages
    ]
    monkeypatch.setattr(model_failure_middleware, "refusal_reason", lambda message: None)
    tools = build_tools(
        create_autospec(ServerStore, instance=True),
        create_autospec(FactCatalog, instance=True),
        create_autospec(CheckStore, instance=True),
        scanner,
    )

    def start(model, checkpointer):
        return Assistant(model, tools, redactor, checkpointer)

    return start


def conversation(messages):
    """What the model is shown of a conversation, without the system prompt."""
    return [(m.type, m.text) for m in messages if not isinstance(m, SystemMessage)]


def test_conversation_continues_after_a_restart_with_another_model(
    database, empty_database, start, add_model
):
    """#46, MDL-04: a new checkpointer on the same database, as after a restart, finds it."""

    async def scenario():
        async with database.checkpointer() as checkpointer:
            await start(add_model("a", AIMessage("It is up")), checkpointer).ask(
                "t1", "Is web1 up?"
            )
        async with database.checkpointer() as checkpointer:
            model = add_model("b", AIMessage("Still up"))
            return await start(model, checkpointer).ask("t1", "And now?")

    assert run(scenario()).text == "Still up"
    assert conversation(add_model.sent[-1]) == [
        ("human", "Is web1 up?"),
        ("ai", "It is up"),
        ("human", "And now?"),
    ]


def test_stored_conversation_has_names_not_addresses(
    database, empty_database, start, add_model, scanner, monkeypatch
):
    """#46, SEC-04: the user's message and the tool results are redacted before they are kept."""
    monkeypatch.setattr(tools_module, "format_report", lambda report: "10.0.0.1: ports is safe")
    scanner.run_check.return_value = CheckResult("web1", "ports", Status.OK, version=2)
    call = AIMessage(
        "",
        tool_calls=[{"name": "run_check", "args": {"name": "ports", "server": "web1"}, "id": "1"}],
    )
    model = add_model("a", call, AIMessage("All safe"))

    async def scenario():
        async with database.checkpointer() as checkpointer:
            await start(model, checkpointer).ask("t1", "Is 10.0.0.1 safe?")
            saved = await checkpointer.aget_tuple(CONFIG)
        return saved.checkpoint["channel_values"]["messages"]

    kept = run(scenario())
    assert [m.text for m in kept if isinstance(m, HumanMessage)] == ["Is web1 safe?"]
    assert [m.text for m in kept if isinstance(m, ToolMessage)] == ["web1: ports is safe"]
    assert not any("10.0.0.1" in m.text for m in kept)


def test_deleted_conversation_does_not_come_back(database, empty_database, start, add_model):
    """#46: after the user deletes a conversation, the same id starts an empty one."""

    async def scenario():
        async with database.checkpointer() as checkpointer:
            history = ConversationHistory(checkpointer)
            await start(add_model("a", AIMessage("Hi")), checkpointer).ask("t1", "Hello")
            await history.delete("t1")
            gone = await history.transcript("t1")
            await start(add_model("b", AIMessage("Hi again")), checkpointer).ask("t1", "Again")
            return gone

    assert run(scenario()) is None
    assert conversation(add_model.sent[-1]) == [("human", "Again")]
