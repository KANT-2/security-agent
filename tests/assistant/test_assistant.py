import asyncio
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langgraph.checkpoint.memory import InMemorySaver

from agent.assistant import (
    Assistant,
    FailureKind,
    ModelFailureError,
    Redactor,
    build_tools,
    model_failure_middleware,
)
from agent.assistant.prompt_builder import PromptBuilder
from agent.checks import Activation, ActivationState, Author, Check, CheckStore
from agent.models import ModelTask, create_task_model
from agent.probes import FactCatalog
from agent.scan import Scanner
from agent.servers import Server, ServerStore

CHECK = Check("ports", "source", Author.MODEL, version=2)
REQUEST = AIMessage(
    "",
    tool_calls=[
        {
            "name": "request_activation",
            "args": {"name": "ports", "version": 2, "server": "web1"},
            "id": "1",
        }
    ],
)


@pytest.fixture
def checks():
    store = create_autospec(CheckStore, instance=True)
    store.get.return_value = CHECK
    store.activation.return_value = Activation()
    return store


@pytest.fixture
def start(checks, monkeypatch):
    """Start an assistant. All of them share one checkpointer."""
    servers = create_autospec(ServerStore, instance=True)
    servers.get.side_effect = lambda name: Server(name, "10.0.0.1", "scan", "/key", "key")
    redactor = create_autospec(Redactor, instance=True)
    redactor.redact.side_effect = lambda messages: [
        m.model_copy(update={"content": m.content.replace("10.0.0.1", "web1")}) for m in messages
    ]
    monkeypatch.setattr(
        model_failure_middleware,
        "refusal_reason",
        lambda message: message.response_metadata.get("refusal"),
    )
    facts = create_autospec(FactCatalog, instance=True)
    tools = build_tools(servers, facts, checks, create_autospec(Scanner, instance=True))
    checkpointer = InMemorySaver()
    return lambda model: Assistant(model, tools, redactor, checkpointer)


def test_everything_sent_to_the_model_is_redacted(start, add_model):
    reply = asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Is 10.0.0.1 safe?"))
    assert reply.text == "Hello"
    [messages] = add_model.sent
    assert [m.content for m in messages if isinstance(m, HumanMessage)] == ["Is web1 safe?"]


def test_activation_request_waits_for_the_administrator(start, checks, add_model):
    assistant = start(add_model("a", REQUEST, AIMessage("Still a draft")))
    reply = asyncio.run(assistant.ask("t", "Activate the ports check"))
    assert reply.activation_requests == (
        {"check": "ports", "version": 2, "source": "source", "server": "web1"},
    )
    checks.get.assert_called_with("ports", 2)

    # Resuming is not an activation: the decision is read from the store.
    assert asyncio.run(assistant.resume("t")).text == "Still a draft"
    assert add_model.sent[-1][-1].content == "ports version 2: draft"
    checks.activate.assert_not_called()


def test_model_learns_what_the_administrator_decided(start, checks, add_model):
    assistant = start(add_model("a", REQUEST, AIMessage("Active on web1")))
    asyncio.run(assistant.ask("t", "Activate the ports check"))

    checks.activation.return_value = Activation(ActivationState.SOME_SERVERS, ("web1",))
    assert asyncio.run(assistant.resume("t")).text == "Active on web1"
    assert add_model.sent[-1][-1].content == "ports version 2: active on web1"


def test_several_activation_requests_in_one_turn(start, checks, add_model):
    checks.get.side_effect = lambda name, version: Check(name, "source", Author.MODEL, version)
    calls = [
        {"name": "request_activation", "args": {"name": n, "version": 1, "server": "web1"}, "id": n}
        for n in ("ports", "banner")
    ]
    assistant = start(add_model("a", AIMessage("", tool_calls=calls), AIMessage("Both drafts")))

    reply = asyncio.run(assistant.ask("t", "Activate both"))
    assert [request["check"] for request in reply.activation_requests] == ["ports", "banner"]

    assert asyncio.run(assistant.resume("t")).text == "Both drafts"
    assert [m.content for m in add_model.sent[-1][-2:]] == [
        "ports version 1: draft",
        "banner version 1: draft",
    ]


@pytest.mark.parametrize(
    ("failure", "kind", "reason"),
    [
        (TimeoutError("too slow"), FailureKind.ERROR, "TimeoutError: too slow"),
        (AIMessage("", response_metadata={"refusal": "cyber"}), FailureKind.REFUSAL, "cyber"),
    ],
)
def test_user_picks_another_model_after_a_failure(start, add_model, failure, kind, reason):
    first = start(add_model("a", AIMessage("Hello"), failure))
    add_model("b", AIMessage("unused"))
    asyncio.run(first.ask("t", "Hi"))
    with pytest.raises(ModelFailureError) as error:
        asyncio.run(first.ask("t", "Scan web1"))
    assert (error.value.kind, error.value.reason) == (kind, reason)
    assert len(add_model.sent) == 2, "another model was called automatically"

    second = start(add_model("b", AIMessage("Done")))
    assert asyncio.run(second.retry("t")).text == "Done"
    assert [m.content for m in add_model.sent[-1][1:]] == ["Hi", "Hello", "Scan web1"]


def test_conversation_needs_a_model(start):
    with pytest.raises(ValueError, match="Unknown provider"):
        start("")


def test_unknown_tool_is_rejected(start, add_model):
    call = AIMessage("", tool_calls=[{"name": "rm_rf", "args": {}, "id": "1"}])
    reply = asyncio.run(start(add_model("a", call, AIMessage("I cannot do that"))).ask("t", "Hi"))
    assert reply.text == "I cannot do that"
    assert "rm_rf is not a valid tool" in add_model.sent[-1][-1].content


def test_conversation_uses_the_chat_effort(start, add_model):
    assistant = start(add_model("a", REQUEST, AIMessage("Still a draft"), supports_effort=True))
    asyncio.run(assistant.ask("t", "Activate the ports check"))
    asyncio.run(assistant.resume("t"))
    assert add_model.efforts == ["medium", "medium"]


def test_model_without_effort_support_runs_at_its_default(start, add_model):
    add_model("b", AIMessage("unused"), supports_effort=True)
    reply = asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Hi"))
    assert reply.text == "Hello"
    assert add_model.efforts == [None], "another model was called"


def test_same_model_gets_the_effort_of_each_task(start, add_model):
    spec = add_model("a", AIMessage("Hello"), AIMessage("check"), supports_effort=True)
    asyncio.run(start(spec).ask("t", "Hi"))
    create_task_model(spec, ModelTask.WRITE_CHECK).invoke("Write a check")
    assert add_model.efforts == ["medium", "high"]


def test_failure_is_not_retried_at_a_higher_effort(start, add_model):
    add_model("b", AIMessage("unused"), supports_effort=True)
    assistant = start(add_model("a", TimeoutError("too slow"), supports_effort=True))
    with pytest.raises(ModelFailureError):
        asyncio.run(assistant.ask("t", "Hi"))
    assert add_model.efforts == ["medium"]


def test_model_gets_the_built_system_prompt(start, add_model):
    asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Hi"))
    [[system, *_]] = add_model.sent
    assert isinstance(system, SystemMessage)
    assert system.content.startswith("You help administrators")
    assert "- request_activation:" in system.content


def test_system_prompt_is_redacted_too(start, add_model, monkeypatch):
    # A summary of earlier turns could repeat an address the user typed.
    monkeypatch.setattr(PromptBuilder, "build", lambda self: "<summary>10.0.0.1</summary>")
    asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Hi"))
    [[system, *_]] = add_model.sent
    assert system.content == "<summary>web1</summary>"
