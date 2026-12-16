from collections.abc import AsyncGenerator, Callable, Mapping
from contextlib import aclosing
from typing import Any

from agent.assistant.assistant import Assistant
from agent.assistant.stream_event import StreamEvent


class Turn:
    """One turn of a conversation, reserved by Conversations.start (#48).

    Use one of ask, retry or resume once. The conversation is free again when its events end,
    or when the caller stops listening. Call close if none of them is used.
    """

    def __init__(self, assistant: Assistant, thread_id: str, release: Callable[[], None]) -> None:
        self._assistant = assistant
        self._thread_id = thread_id
        self._release = release

    def ask(self, message: str) -> AsyncGenerator[StreamEvent, None]:
        return self._released(self._assistant.stream_ask(self._thread_id, message))

    def retry(self) -> AsyncGenerator[StreamEvent, None]:
        return self._released(self._assistant.stream_retry(self._thread_id))

    def resume(self, answers: Mapping[str, Any] | None = None) -> AsyncGenerator[StreamEvent, None]:
        """`answers` holds the answers to questions by request id (see Assistant.resume)."""
        return self._released(self._assistant.stream_resume(self._thread_id, answers))

    def close(self) -> None:
        self._release()

    async def _released(
        self, events: AsyncGenerator[StreamEvent, None]
    ) -> AsyncGenerator[StreamEvent, None]:
        # Closing these events closes the turn's own, which stops the turn before it is released.
        try:
            async with aclosing(events):
                async for event in events:
                    yield event
        finally:
            self._release()
