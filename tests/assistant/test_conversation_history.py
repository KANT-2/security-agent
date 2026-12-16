import asyncio
from unittest.mock import create_autospec

import pytest
from langchain.tools import tool
from langchain_core.messages import AIMessage
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import interrupt

from agent.assistant import (
    Assistant,
    ConversationHistory,
    Redactor,
    TranscriptEntry,
    TranscriptPart,
    model_failure_middleware,
)
from agent.assistant.compaction_middleware import CompactionMiddleware
from agent.assistant.system_prompt import TOOL_RULES


@tool
async def scan_server(server: str) -> str:
    """Scan a server."""
    return "raw output from 10.0.0.1"


@tool
async def ask(question: str) -> str:
    """Ask the user."""
    return str(interrupt({"type": "question", "question": question}))


@pytest.fixture
def chat(add_model, monkeypatch):
    """Start conversations that share one checkpointer, and read them back."""
    monkeypatch.setattr(model_failure_middleware, "refusal_reason", lambda message: None)
    monkeypatch.setitem(TOOL_RULES, "ask", "When you need the user to choose.")
    redactor = create_autospec(Redactor, instance=True)
    redactor.redact.side_effect = lambda messages: messages
    saver = InMemorySaver()

    def say(thread_id, message, *replies):
        assistant = Assistant(add_model("a", *replies), [scan_server, ask], redactor, saver)
        return asyncio.run(assistant.ask(thread_id, message))

    say.history = ConversationHistory(saver)
    return say


def call(name, **args):
    return AIMessage("", tool_calls=[{"name": name, "args": args, "id": name}])


def test_conversations_are_listed_newest_first(chat):
    chat("old", "  Is   web1\nsafe? ", AIMessage("Yes"))
    chat("new", "Scan web1", AIMessage("Done"))
    summaries = asyncio.run(chat.history.summaries())
    assert [(s.thread_id, s.title) for s in summaries] == [
        ("new", "Scan web1"),
        ("old", "Is web1 safe?"),
    ]
    assert summaries[0].updated > summaries[1].updated


def test_long_titles_are_shortened(chat):
    chat("t", "x" * 100, AIMessage("Ok"))
    [summary] = asyncio.run(chat.history.summaries())
    assert summary.title == "x" * 39 + "…"


def test_transcript_shows_text_and_tool_names_but_no_tool_output(chat):
    running = call("scan_server", server="web1").model_copy(update={"content": "Scanning"})
    chat("t", "Scan web1", running, AIMessage("web1 is vulnerable"))
    transcript = asyncio.run(chat.history.transcript("t"))
    assert transcript.title == "Scan web1"
    assert transcript.entries == (
        TranscriptEntry("user", (TranscriptPart("text", "Scan web1"),)),
        TranscriptEntry(
            "agent",
            (
                TranscriptPart("text", "Scanning"),
                TranscriptPart("tool", tool="scan_server"),
                TranscriptPart("text", "web1 is vulnerable"),
            ),
        ),
    )
    assert "raw output" not in repr(transcript)
    assert transcript.requests == ()


def test_transcript_keeps_the_requests_still_waiting(chat):
    reply = chat("t", "Collect again", call("ask", question="Which servers?"))
    transcript = asyncio.run(chat.history.transcript("t"))
    assert transcript.requests == reply.activation_requests
    assert transcript.requests[0]["question"] == "Which servers?"


def test_deleted_and_unknown_conversations_are_gone(chat):
    chat("t", "Hello", AIMessage("Hi"))
    asyncio.run(chat.history.delete("t"))
    assert asyncio.run(chat.history.transcript("t")) is None
    assert asyncio.run(chat.history.summaries()) == []
    assert asyncio.run(chat.history.transcript("never")) is None


@pytest.fixture
def compact_early(monkeypatch):
    """Compact before every model call once there is a turn to summarize, keeping one message."""
    monkeypatch.setattr(CompactionMiddleware, "tokens", 1)
    monkeypatch.setattr(CompactionMiddleware, "keep_messages", 1)


def shown(transcript):
    return [part.text for entry in transcript.entries for part in entry.parts]


def test_compacted_conversation_is_shown_whole_without_the_summary(chat, compact_early):
    """#51: compaction changes what the model reads, not what the user sees."""
    chat("t", "Write a ports check", AIMessage("Written"))
    chat("t", "Is it active?", AIMessage("Wrote the ports check"), AIMessage("Still waiting"))

    transcript = asyncio.run(chat.history.transcript("t"))
    assert transcript.title == "Write a ports check"
    assert shown(transcript) == ["Write a ports check", "Written", "Is it active?", "Still waiting"]
    [summary] = asyncio.run(chat.history.summaries())
    assert summary.title == "Write a ports check"


def test_conversation_compacted_twice_is_shown_whole(chat, compact_early):
    chat("t", "Q1", AIMessage("A1"))
    chat("t", "Q2", AIMessage("Summary 1"), AIMessage("A2"))
    chat("t", "Q3", AIMessage("Summary 2"), AIMessage("A3"))
    assert shown(asyncio.run(chat.history.transcript("t"))) == ["Q1", "A1", "Q2", "A2", "Q3", "A3"]


def test_conversation_never_compacted_reads_only_its_latest_checkpoint(chat):
    chat("t", "Q1", AIMessage("A1"))
    chat("t", "Q2", AIMessage("A2"))

    def earlier(*args, **kwargs):
        raise AssertionError("earlier checkpoints were read")

    chat.history._checkpointer.alist = earlier
    assert shown(asyncio.run(chat.history.transcript("t"))) == ["Q1", "A1", "Q2", "A2"]
