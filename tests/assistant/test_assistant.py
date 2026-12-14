import asyncio
from unittest.mock import create_autospec

import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langgraph.checkpoint.memory import InMemorySaver

from agent.assistant import (
    Assistant,
    FailureKind,
    ModelFailureError,
    Redactor,
    build_tools,
    model_failure_middleware,
)
from agent.checks import Author, Check, CheckStore
from agent.results import CheckResult, Status
from agent.scan import ApprovalRequiredError, Scanner
from agent.servers import ServerStore

CHECK = Check("ports", "source", Author.MODEL)
RUN_CHECK = AIMessage(
    "", tool_calls=[{"name": "run_check", "args": {"name": "ports", "server": "web1"}, "id": "1"}]
)


@pytest.fixture
def scanner(monkeypatch):
    monkeypatch.setattr("agent.assistant.tools.format_report", lambda report: str(report))
    return create_autospec(Scanner, instance=True)


@pytest.fixture
def start(scanner, monkeypatch):
    """Start an assistant. All of them share one checkpointer."""
    checks = create_autospec(CheckStore, instance=True)
    checks.get.return_value = CHECK
    redactor = create_autospec(Redactor, instance=True)
    redactor.redact.side_effect = lambda messages: [
        m.model_copy(update={"content": m.content.replace("10.0.0.1", "web1")}) for m in messages
    ]
    monkeypatch.setattr(
        model_failure_middleware,
        "refusal_reason",
        lambda message: message.response_metadata.get("refusal"),
    )
    tools = build_tools(create_autospec(ServerStore, instance=True), checks, scanner)
    checkpointer = InMemorySaver()
    return lambda model: Assistant(model, tools, redactor, checkpointer)


def test_everything_sent_to_the_model_is_redacted(start, add_model):
    reply = asyncio.run(start(add_model("a", AIMessage("Hello"))).ask("t", "Is 10.0.0.1 safe?"))
    assert reply.text == "Hello"
    [messages] = add_model.sent
    assert [m.content for m in messages if isinstance(m, HumanMessage)] == ["Is web1 safe?"]


def test_run_waits_for_the_administrator(start, scanner, add_model):
    scanner.run_check.side_effect = ApprovalRequiredError(CHECK, "web1")
    assistant = start(add_model("a", RUN_CHECK, AIMessage("Not approved")))
    reply = asyncio.run(assistant.ask("t", "Check the ports"))
    assert reply.approval_request == {"check": "ports", "source": "source", "server": "web1"}

    # Resuming is not an approval: the scanner still refuses, and the model is told so.
    assert asyncio.run(assistant.resume("t")).text == "Not approved"
    assert add_model.sent[-1][-1].content.startswith("Rejected: ")


def test_run_continues_after_approval(start, scanner, add_model):
    scanner.run_check.side_effect = ApprovalRequiredError(CHECK, "web1")
    assistant = start(add_model("a", RUN_CHECK, AIMessage("All ports are fine")))
    asyncio.run(assistant.ask("t", "Check the ports"))

    scanner.run_check.side_effect = None
    scanner.run_check.return_value = CheckResult("web1", "ports", Status.OK)
    assert asyncio.run(assistant.resume("t")).text == "All ports are fine"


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
