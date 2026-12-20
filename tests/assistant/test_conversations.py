import asyncio
from unittest.mock import create_autospec

import pytest

from agent.assistant import (
    Assistant,
    ConversationBusyError,
    Conversations,
    EventKind,
    StreamEvent,
)

END = StreamEvent(EventKind.END)


@pytest.fixture
def closed():
    """How many event streams of the assistants were closed."""
    return []


@pytest.fixture
def created():
    """The assistants built, by model and effort, in order."""
    return {}


@pytest.fixture
def conversations(created, closed):
    async def answer(*_, **__):
        try:
            yield StreamEvent(EventKind.TEXT, text="Hello")
            yield END
        finally:
            closed.append(True)

    def create(model, effort):
        key = (model, effort)
        assert key not in created, "built twice"
        created[key] = create_autospec(Assistant, instance=True)
        for name in ("stream_ask", "stream_retry", "stream_resume"):
            getattr(created[key], name).side_effect = answer
        return created[key]

    return Conversations(create)


def collect(stream):
    async def run():
        return [event async for event in stream]

    return asyncio.run(run())


def test_assistant_is_built_once_per_model_and_effort(conversations, created):
    for model, thread, effort in (
        ("a:x", "1", None),
        ("a:x", "2", None),
        ("b:y", "1", None),
        ("a:x", "3", "high"),
        ("a:x", "4", "high"),
    ):
        assert collect(conversations.start(model, thread, effort).ask("Hi"))[-1] == END
    assert list(created) == [("a:x", None), ("b:y", None), ("a:x", "high")]


def test_answers_go_with_the_continuation(conversations, created):
    collect(conversations.start("a:x", "1").resume({"q1": ["web1"]}))
    created["a:x", None].stream_resume.assert_called_once_with("1", {"q1": ["web1"]}, user=None)


def test_second_turn_of_a_running_conversation_is_rejected(conversations):
    turn = conversations.start("a:x", "1")
    with pytest.raises(ConversationBusyError):
        conversations.start("b:y", "1")
    # Other conversations are not held up.
    conversations.start("a:x", "2").close()

    collect(turn.ask("Hi"))
    conversations.start("a:x", "1").close()


def test_running_conversation_cannot_be_held_and_a_held_one_cannot_start(conversations):
    """#46: deleting a conversation while its turn runs would let the turn save it again."""
    turn = conversations.start("a:x", "1")
    with pytest.raises(ConversationBusyError), conversations.held("1"):
        pass
    collect(turn.ask("Hi"))

    with conversations.held("1"), pytest.raises(ConversationBusyError):
        conversations.start("a:x", "1")
    # Free again afterwards, even when the held work fails.
    with pytest.raises(RuntimeError), conversations.held("1"):
        raise RuntimeError
    conversations.start("a:x", "1").close()


def test_conversation_is_free_when_the_listener_stops(conversations, closed):
    async def first_event_only():
        stream = conversations.start("a:x", "1").resume()
        event = await anext(stream)
        await stream.aclose()
        return event

    assert asyncio.run(first_event_only()).kind is EventKind.TEXT
    # The assistant's events were closed too, which stops its turn.
    assert closed == [True]
    conversations.start("a:x", "1").close()


def test_conversation_is_free_when_the_turn_fails(conversations, created):
    async def failing(*_, **__):
        raise RuntimeError("store is down")
        yield

    turn = conversations.start("a:x", "1")
    created["a:x", None].stream_retry.side_effect = failing
    with pytest.raises(RuntimeError):
        collect(turn.retry())
    conversations.start("a:x", "1").close()


def test_conversation_ids_are_made_by_the_server():
    ids = {Conversations.new_thread() for _ in range(100)}
    assert len(ids) == 100
    assert all(len(thread) == 32 and int(thread, 16) >= 0 for thread in ids)


def test_turn_is_run_for_the_signed_in_user(conversations, created):
    """#47: the user goes with every kind of turn, so their settings are used."""
    collect(conversations.start("a:x", "1", user=7).ask("Hi"))
    collect(conversations.start("a:x", "1", user=7).retry())
    collect(conversations.start("a:x", "1", user=7).resume({"q1": "yes"}))
    assistant = created["a:x", None]
    assistant.stream_ask.assert_called_once_with("1", "Hi", user=7, results=())
    assistant.stream_retry.assert_called_once_with("1", user=7)
    assistant.stream_resume.assert_called_once_with("1", {"q1": "yes"}, user=7)
