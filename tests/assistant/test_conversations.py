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
    """The assistants built, by model, in order."""
    return {}


@pytest.fixture
def conversations(created, closed):
    async def answer(*_):
        try:
            yield StreamEvent(EventKind.TEXT, text="Hello")
            yield END
        finally:
            closed.append(True)

    def create(model):
        assert model not in created, "built twice"
        created[model] = create_autospec(Assistant, instance=True)
        for name in ("stream_ask", "stream_retry", "stream_resume"):
            getattr(created[model], name).side_effect = answer
        return created[model]

    return Conversations(create)


def collect(stream):
    async def run():
        return [event async for event in stream]

    return asyncio.run(run())


def test_assistant_is_built_once_per_model(conversations, created):
    for model, thread in (("a:x", "1"), ("a:x", "2"), ("b:y", "1")):
        assert collect(conversations.start(model, thread).ask("Hi"))[-1] == END
    assert list(created) == ["a:x", "b:y"]


def test_second_turn_of_a_running_conversation_is_rejected(conversations):
    turn = conversations.start("a:x", "1")
    with pytest.raises(ConversationBusyError):
        conversations.start("b:y", "1")
    # Other conversations are not held up.
    conversations.start("a:x", "2").close()

    collect(turn.ask("Hi"))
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
    async def failing(*_):
        raise RuntimeError("store is down")
        yield

    turn = conversations.start("a:x", "1")
    created["a:x"].stream_retry.side_effect = failing
    with pytest.raises(RuntimeError):
        collect(turn.retry())
    conversations.start("a:x", "1").close()


def test_conversation_ids_are_made_by_the_server():
    ids = {Conversations.new_thread() for _ in range(100)}
    assert len(ids) == 100
    assert all(len(thread) == 32 and int(thread, 16) >= 0 for thread in ids)
