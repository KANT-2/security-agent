from collections.abc import AsyncGenerator, Callable, Mapping, Sequence
from contextlib import aclosing
from typing import Any

from agent.assistant.assistant import Assistant
from agent.assistant.posted_result import PostedResult
from agent.assistant.stream_event import StreamEvent


class Turn:
    """One turn of a conversation, reserved by Conversations.start (#48).

    Use one of ask, retry or resume once. The conversation is free again when its events end,
    or when the caller stops listening. Call close if none of them is used.
    """

    def __init__(
        self,
        assistant: Assistant,
        thread_id: str,
        release: Callable[[], None],
        *,
        user: int | None = None,
    ) -> None:
        self._assistant = assistant
        self._thread_id = thread_id
        self._release = release
        self._user = user

    def ask(
        self, message: str, results: Sequence[tuple[int, PostedResult]] = ()
    ) -> AsyncGenerator[StreamEvent, None]:
        """`results` were posted in a main conversation since its last turn (WEB-02)."""
        events = self._assistant.stream_ask(
            self._thread_id, message, user=self._user, results=results
        )
        return self._released(events)

    def retry(self) -> AsyncGenerator[StreamEvent, None]:
        return self._released(self._assistant.stream_retry(self._thread_id, user=self._user))

    def resume(self, answers: Mapping[str, Any] | None = None) -> AsyncGenerator[StreamEvent, None]:
        """`answers` holds the answers to questions by request id (see Assistant.resume)."""
        events = self._assistant.stream_resume(self._thread_id, answers, user=self._user)
        return self._released(events)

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
