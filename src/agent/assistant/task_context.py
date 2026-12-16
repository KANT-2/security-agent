from contextvars import ContextVar
from dataclasses import dataclass, field

from langchain_core.messages import AIMessage

from agent.results import ServerReport


@dataclass
class TaskContext:
    """Per-run data that is not kept in the conversation state.

    `reports` collects the verdicts of the tools as objects. The model sees only their text.
    The token counts are of model calls outside the conversation, by hooks and for summaries.
    `user` is the signed-in user of the turn, or None, and `preferences` their saved answer
    settings (#47). The model can read the settings in the prompt but never choose the user.
    """

    reports: list[ServerReport] = field(default_factory=list)
    user: int | None = None
    preferences: dict[str, str] = field(default_factory=dict)
    input_tokens: int = 0
    output_tokens: int = 0

    def count(self, reply: AIMessage) -> None:
        if usage := reply.usage_metadata:
            self.input_tokens += usage["input_tokens"]
            self.output_tokens += usage["output_tokens"]


# The context of the task running now. Set by Assistant for the whole task, hooks included.
CURRENT_TASK: ContextVar[TaskContext | None] = ContextVar("current_task", default=None)
