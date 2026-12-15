from collections.abc import Callable
from uuid import uuid4

from agent.assistant.assistant import Assistant
from agent.assistant.conversation_busy_error import ConversationBusyError
from agent.assistant.turn import Turn


class Conversations:
    """The conversations of one web server process (#48).

    Create it once when the server starts, with a function that builds an Assistant for a model
    (for example `lambda model: application.assistant(model, checkpointer)`). The user picks the
    model for each request (MDL-01). An Assistant is built once per model and reused: the tools,
    redaction and checkpointer are the same for all of them.
    """

    def __init__(self, create: Callable[[str], Assistant]) -> None:
        self._create = create
        self._assistants: dict[str, Assistant] = {}
        self._running: set[str] = set()

    @staticmethod
    def new_thread() -> str:
        """A new conversation id. The server makes ids; ids from the browser are not trusted."""
        return uuid4().hex

    def start(self, model: str, thread_id: str) -> Turn:
        """Reserve the conversation for one turn with `model`.

        Raises ConversationBusyError at once if a turn of it is still running, for example from
        another browser tab. The check and the reservation happen without a pause, so two
        requests cannot both pass.
        """
        if thread_id in self._running:
            raise ConversationBusyError(f"A turn of conversation {thread_id} is still running")
        assistant = self._assistant(model)
        self._running.add(thread_id)
        return Turn(assistant, thread_id, lambda: self._running.discard(thread_id))

    def _assistant(self, model: str) -> Assistant:
        if model not in self._assistants:
            self._assistants[model] = self._create(model)
        return self._assistants[model]
