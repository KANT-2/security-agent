from collections.abc import Callable, Iterator
from contextlib import contextmanager
from uuid import uuid4

from agent.assistant.assistant import Assistant
from agent.assistant.conversation_busy_error import ConversationBusyError
from agent.assistant.turn import Turn


class Conversations:
    """The conversations of one web server process (#48).

    Create it once when the server starts, with a function that builds an Assistant for a model
    and a reasoning effort (for example
    `lambda model, effort: application.assistant(model, checkpointer, effort)`). The user picks
    both for each request (MDL-01). An Assistant is built once per model and effort and reused:
    the tools, redaction and checkpointer are the same for all of them.
    """

    def __init__(self, create: Callable[[str, str | None], Assistant]) -> None:
        self._create = create
        self._assistants: dict[tuple[str, str | None], Assistant] = {}
        self._running: set[str] = set()

    @staticmethod
    def new_thread() -> str:
        """A new conversation id. The server makes ids; ids from the browser are not trusted."""
        return uuid4().hex

    def start(
        self, model: str, thread_id: str, effort: str | None = None, *, user: int | None = None
    ) -> Turn:
        """Reserve the conversation for one turn with `model` at `effort`, for `user`.

        `user` is who the turn is for, whose saved answer settings it uses (#47) and whose
        record it is (#69): the signed-in user, or until sign-in is decided the first
        administrator the web page stands for.

        Raises ConversationBusyError at once if a turn of it is still running, for example from
        another browser tab. The check and the reservation happen without a pause, so two
        requests cannot both pass. Raises ValueError for a model or effort that cannot be used,
        before anything is reserved.
        """
        self._check_free(thread_id)
        assistant = self._assistant(model, effort)
        self._running.add(thread_id)
        return Turn(assistant, thread_id, lambda: self._running.discard(thread_id), user=user)

    @contextmanager
    def held(self, thread_id: str) -> Iterator[None]:
        """Hold the conversation while it is changed outside a turn, such as when it is deleted.

        Raises ConversationBusyError at once if a turn of it is running: the turn's next
        checkpoint would bring a deleted conversation back (#46). No turn starts while it is held.
        """
        self._check_free(thread_id)
        self._running.add(thread_id)
        try:
            yield
        finally:
            self._running.discard(thread_id)

    def _check_free(self, thread_id: str) -> None:
        if thread_id in self._running:
            raise ConversationBusyError(f"A turn of conversation {thread_id} is still running")

    def _assistant(self, model: str, effort: str | None) -> Assistant:
        if (model, effort) not in self._assistants:
            self._assistants[model, effort] = self._create(model, effort)
        return self._assistants[model, effort]
