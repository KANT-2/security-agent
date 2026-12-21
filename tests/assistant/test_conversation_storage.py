"""Conversations kept in Postgres (#46), with the checkpointer the web server uses."""

import asyncio
from unittest.mock import create_autospec

import psycopg
import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from agent.assistant import (
    Assistant,
    ConversationHistory,
    ModelFailureError,
    Redactor,
    build_tools,
)
from agent.assistant import tools as tools_module
from agent.checks import CheckStore
from agent.probes import FactCatalog
from agent.results import CheckResult, ServerReport, Status
from agent.scan import Scanner
from agent.servers import Server, ServerStore

CONFIG = {"configurable": {"thread_id": "t1", "checkpoint_ns": ""}}


def run(coroutine):
    """psycopg cannot run async on Windows' default event loop, so tests pick the selector one."""
    with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
        return runner.run(coroutine)


@pytest.fixture
def scanner():
    return create_autospec(Scanner, instance=True)


@pytest.fixture
def start(scanner):
    """Start an assistant on a checkpointer. web1 is registered at 10.0.0.1."""
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = [Server("web1", "10.0.0.1", "scan", "/key", "key")]
    tools = build_tools(
        servers,
        create_autospec(FactCatalog, instance=True),
        create_autospec(CheckStore, instance=True),
        scanner,
    )

    def start(model, checkpointer):
        return Assistant(model, tools, Redactor(servers), checkpointer)

    return start


def stored(url):
    """Everything kept of the conversations, as text."""
    with psycopg.connect(url) as connection:
        rows = [
            connection.execute(f"SELECT * FROM {table}").fetchall()
            for table in ("checkpoints", "checkpoint_blobs", "checkpoint_writes")
        ]
    return repr(rows)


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
    database, empty_database, postgres, start, add_model, scanner, monkeypatch
):
    """#46, SEC-04: the user's message and the tool results are redacted before they are kept.

    The model's own words are kept as they are: it is never shown an address to repeat.
    """
    monkeypatch.setattr(tools_module, "format_report", lambda report: "10.0.0.1: ports is safe")
    scanner.check_report.return_value = ServerReport(
        "web1",
        check_results=(CheckResult("web1", "ports", Status.OK, version=2),),
        only_checks=True,
    )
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
    assert "10.0.0.1" not in stored(postgres.owner_url)


def test_failed_step_is_kept_without_its_error_text(
    database, empty_database, postgres, start, add_model
):
    """#46, SEC-04: LangGraph keeps a failed step's error, whose text the model never saw."""
    model = add_model("a", ConnectionError("Could not reach 10.0.0.1 as scan"))

    async def scenario():
        async with database.checkpointer() as checkpointer:
            with pytest.raises(ModelFailureError):
                await start(model, checkpointer).ask("t1", "Is web1 up?")

    run(scenario())
    kept = stored(postgres.owner_url)
    assert "ModelFailureError" in kept
    assert "10.0.0.1" not in kept and "as scan" not in kept


def test_conversation_list_reads_only_the_first_checkpoints(
    database, empty_database, start, add_model, monkeypatch
):
    """#46: reading every checkpoint of every conversation would get slow as they grow."""

    async def scenario():
        async with database.checkpointer() as checkpointer:
            await start(add_model("a", AIMessage("Up")), checkpointer).ask("t1", "Is web1 up?")
            answers = add_model("b", AIMessage("One"), AIMessage("Two"), AIMessage("Three"))
            for text in ("First", "Second", "Third"):
                await start(answers, checkpointer).ask("t2", text)
            read = []
            get = checkpointer.aget_tuple

            async def counted(config):
                read.append(config["configurable"]["thread_id"])
                return await get(config)

            async def listed(*args, **kwargs):
                raise AssertionError("every checkpoint was read")
                yield

            monkeypatch.setattr(checkpointer, "aget_tuple", counted)
            monkeypatch.setattr(checkpointer, "alist", listed)
            return await ConversationHistory(checkpointer).summaries(), read

    summaries, read = run(scenario())
    assert [(s.thread_id, s.title) for s in summaries] == [("t2", "First"), ("t1", "Is web1 up?")]
    assert summaries[0].updated > summaries[1].updated
    assert read.count("t2") <= 2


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
