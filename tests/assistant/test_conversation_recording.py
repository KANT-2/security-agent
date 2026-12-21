"""A turn of a signed-in user is stored with its tool and model calls (#69)."""

import asyncio
import logging
from pathlib import Path
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage
from langgraph.checkpoint.memory import InMemorySaver

from agent.assistant import (
    Assistant,
    ConversationRecorder,
    ConversationStore,
    MainConversations,
    MessageRole,
    ModelCallLog,
    ModelCallOutcome,
    ModelFailureError,
    PostedResult,
    Redactor,
    ToolCallLog,
    ToolCallStatus,
    build_tools,
)
from agent.assistant.compaction_middleware import CompactionMiddleware
from agent.checks import Activation, Author, Check, CheckStore
from agent.models import PROVIDERS, ModelTask
from agent.probes import FactCatalog
from agent.scan import Scanner
from agent.servers import Server, ServerStore
from agent.storage import DatabaseError
from agent.users import UserStore

USAGE = {"input_tokens": 40, "output_tokens": 7, "total_tokens": 47}
REFUSAL = AIMessage(
    "",
    response_metadata={
        "model_provider": "anthropic",
        "stop_reason": "refusal",
        "normalized_finish_reason": "refusal",
        "stop_details": {"category": "cyber", "explanation": None, "type": "refusal"},
    },
)


def _call(tool, **args):
    return {"name": tool, "args": args, "id": "1"}


@pytest.fixture
def servers():
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = [
        Server("web1", "10.0.0.5", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")
    ]
    servers.get.side_effect = lambda name: servers.all.return_value[0]
    return servers


@pytest.fixture
def checks():
    store = create_autospec(CheckStore, instance=True)
    store.get.return_value = Check("ports", "source", Author.MODEL, version=2)
    store.activation.return_value = Activation()
    return store


@pytest.fixture
def scanner():
    scanner = create_autospec(Scanner, instance=True)
    scanner.root_requests.return_value = []
    return scanner


@pytest.fixture
def stores(database, empty_database, servers):
    redactor = Redactor(servers)
    return (
        ConversationStore(database, redactor),
        ToolCallLog(database, redactor),
        ModelCallLog(database),
    )


@pytest.fixture
def users(database, stores):
    return UserStore(database)


@pytest.fixture
def alice(users):
    return users.sign_up("alice").id


@pytest.fixture
def start(stores, servers, checks, scanner):
    """An assistant that stores its turns. All of them share one checkpointer."""
    redactor = Redactor(servers)
    facts = create_autospec(FactCatalog, instance=True)
    facts.all.return_value = []
    tools = build_tools(servers, facts, checks, scanner)
    checkpointer = InMemorySaver()
    records = ConversationRecorder(*stores)
    return lambda model, effort=None: Assistant(
        model, tools, redactor, checkpointer, effort, records=records
    )


def test_turn_of_a_user_stores_its_messages_tool_calls_and_model_calls(
    start, stores, alice, add_model
):
    conversations, tool_calls, model_calls = stores
    model = add_model(
        "a",
        AIMessage("Looking", tool_calls=[_call("list_servers")], usage_metadata=USAGE),
        AIMessage("web1 has no findings", usage_metadata=USAGE),
    )
    reply = asyncio.run(start(model).ask("t", "Is 10.0.0.5 safe?", user=alice))
    assert reply.text == "web1 has no findings"

    conversation = conversations.get("t")
    # The address the user typed is kept as the name of its server (SEC-04).
    assert (conversation.user_id, conversation.title) == (alice, "Is web1 safe?")
    user, asked, answer = conversations.messages(conversation.id)
    assert [(m.role, m.content) for m in (user, asked, answer)] == [
        (MessageRole.USER, "Is web1 safe?"),
        (MessageRole.ASSISTANT, "Looking"),
        (MessageRole.ASSISTANT, "web1 has no findings"),
    ]
    assert (answer.provider, answer.model) == ("a", "model")

    [call] = tool_calls.of_conversation(conversation.id)
    assert (call.message_id, call.message_at) == (asked.id, asked.created_at)
    assert (call.tool, call.arguments, call.result) == ("list_servers", {}, '["web1"]')
    assert (call.status, call.error_kind) == (ToolCallStatus.SUCCESS, "")
    assert call.started_at <= call.ended_at

    calls = model_calls.of_conversation(conversation.id)
    assert [(c.task, c.outcome, c.message_id) for c in calls] == [
        (ModelTask.CHAT, ModelCallOutcome.ANSWER, asked.id),
        (ModelTask.CHAT, ModelCallOutcome.ANSWER, answer.id),
    ]
    assert {(c.provider, c.model, c.input_tokens, c.output_tokens) for c in calls} == {
        ("a", "model", 40, 7)
    }


def test_next_turn_adds_to_the_same_conversation(start, stores, alice, add_model):
    conversations, _, model_calls = stores
    assistant = start(add_model("a", AIMessage("Hello"), AIMessage("Still fine")))
    asyncio.run(assistant.ask("t", "Hi", user=alice))
    asyncio.run(assistant.ask("t", "And now?", user=alice))

    [conversation] = conversations.of_user(alice)
    assert conversation.title == "Hi"
    contents = [m.content for m in conversations.messages(conversation.id)]
    assert contents == ["Hi", "Hello", "And now?", "Still fine"]
    assert len(model_calls.of_conversation(conversation.id)) == 2


def test_turn_without_a_user_is_not_stored(start, stores, add_model, caplog):
    """Not even tried: every web turn has no user until sign-in (WEB-01), and none is a failure."""
    conversations, _, _ = stores
    with caplog.at_level(logging.WARNING, logger="agent.assistant.conversation_recorder"):
        asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Hi"))
    assert conversations.get("t") is None
    assert caplog.records == []


def test_failed_tool_call_keeps_the_type_of_its_error_only(
    start, stores, alice, scanner, add_model
):
    conversations, tool_calls, _ = stores
    scanner.check_report.side_effect = RuntimeError("could not reach db.internal:5432")
    run = _call("run_check", name="ports", server="web1")
    model = add_model("a", AIMessage("", tool_calls=[run]), AIMessage("The check failed"))
    asyncio.run(start(model).ask("t", "Look up web1", user=alice))

    [call] = tool_calls.of_conversation(conversations.get("t").id)
    assert (call.status, call.error_kind) == (ToolCallStatus.ERROR, "RuntimeError")
    assert "db.internal" not in call.result


def test_refusal_is_stored_with_the_message_it_refused(start, stores, alice, add_model):
    conversations, _, model_calls = stores
    with pytest.raises(ModelFailureError):
        asyncio.run(start(add_model("a", REFUSAL)).ask("t", "Scan web1", user=alice))

    conversation = conversations.get("t")
    [message] = conversations.messages(conversation.id)
    assert (message.role, message.content) == (MessageRole.USER, "Scan web1")
    [call] = model_calls.of_conversation(conversation.id)
    # No message of the model was kept: the refusal stays out of the conversation (MDL-04).
    assert (call.outcome, call.message_id) == (ModelCallOutcome.REFUSAL, None)


def test_resumed_turn_stores_the_result_under_the_message_that_asked(
    start, stores, alice, add_model
):
    conversations, tool_calls, _ = stores
    request = _call("request_activation", name="ports", version=2, server="web1")
    assistant = start(add_model("a", AIMessage("", tool_calls=[request]), AIMessage("A draft")))
    asyncio.run(assistant.ask("t", "Activate ports", user=alice))
    asyncio.run(assistant.resume("t", user=alice))

    conversation = conversations.get("t")
    _, asked, answer = conversations.messages(conversation.id)
    assert answer.content == "A draft"
    [call] = tool_calls.of_conversation(conversation.id)
    assert (call.tool, call.message_id) == ("request_activation", asked.id)
    assert call.result == "ports version 2: draft"


def test_summary_is_stored_as_a_model_call_and_not_as_a_message(
    start, stores, alice, add_model, monkeypatch
):
    monkeypatch.setattr(CompactionMiddleware, "tokens", 1)
    monkeypatch.setattr(CompactionMiddleware, "keep_messages", 1)
    conversations, _, model_calls = stores
    summary = AIMessage("The user said hi", usage_metadata=USAGE)
    assistant = start(add_model("a", AIMessage("Hello"), summary, AIMessage("Fine")))
    asyncio.run(assistant.ask("t", "Hi", user=alice))
    asyncio.run(assistant.ask("t", "How is web1?", user=alice))

    conversation = conversations.get("t")
    contents = [m.content for m in conversations.messages(conversation.id)]
    assert contents == ["Hi", "Hello", "How is web1?", "Fine"]
    tasks = [(c.task, c.message_id is None) for c in model_calls.of_conversation(conversation.id)]
    assert tasks == [
        (ModelTask.CHAT, False),
        (ModelTask.SUMMARIZE, True),
        (ModelTask.CHAT, False),
    ]


def test_another_users_conversation_is_not_added_to(start, stores, alice, users, add_model):
    conversations, _, _ = stores
    bob = users.sign_up("bob").id
    assistant = start(add_model("a", AIMessage("Hello"), AIMessage("Hello bob")))
    asyncio.run(assistant.ask("t", "Hi", user=alice))
    asyncio.run(assistant.ask("t", "Hi from bob", user=bob))

    conversation = conversations.get("t")
    assert conversation.user_id == alice
    assert [m.content for m in conversations.messages(conversation.id)] == ["Hi", "Hello"]


def test_answer_comes_even_when_it_cannot_be_stored(
    start, stores, alice, add_model, monkeypatch, caplog
):
    conversations, _, _ = stores

    def unavailable(*args, **kwargs):
        raise DatabaseError("Could not reach the database")

    monkeypatch.setattr(conversations, "add_message", unavailable)
    with caplog.at_level(logging.WARNING):
        reply = asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Hi", user=alice))
    assert reply.text == "Hello"
    assert "Could not store the turn of a conversation (DatabaseError)" in caplog.text


@pytest.mark.parametrize("effort", ["low", "xhigh"])
def test_a_turn_at_any_effort_of_the_profile_is_answered_and_kept(
    start, stores, alice, add_model, effort
):
    """MDL-01: a level beyond the three every provider takes, such as Claude's xhigh, still works.

    The record keeps the level as it was sent.
    """
    conversations, _, model_calls = stores
    model = add_model("a", AIMessage("Fine", usage_metadata=USAGE))
    PROVIDERS["a"].profile = {"reasoning_effort_levels": ["low", "high", "xhigh", "max"]}
    reply = asyncio.run(start(model, effort).ask("t", "Hi", user=alice))
    assert reply.text == "Fine"
    assert add_model.efforts == [effort]
    [call] = model_calls.of_conversation(conversations.get("t").id)
    assert call.effort == effort


def test_a_turn_in_the_main_conversation_stores_the_results_once(start, stores, alice, add_model):
    """WEB-02: the message that gives the model the results is not stored as the user's."""
    conversations, _, _ = stores
    mains = MainConversations(conversations)
    main = mains.of(alice)
    result = mains.post(alice, PostedResult(failure="OSError"))
    model = add_model("a", AIMessage("The scan could not run", usage_metadata=USAGE))

    taken = mains.undelivered(alice, main.thread_id)
    asyncio.run(start(model).ask(main.thread_id, "Why?", user=alice, results=taken))

    stored = conversations.messages(main.id)
    assert [(m.role, m.content) for m in stored] == [
        (MessageRole.RESULT, result.content),
        (MessageRole.USER, "Why?"),
        (MessageRole.ASSISTANT, "The scan could not run"),
    ]
    assert conversations.get(main.thread_id).title == "Main conversation"
