from dataclasses import dataclass
from datetime import datetime

from agent.assistant.message_role import MessageRole


@dataclass(frozen=True)
class LoggedMessage:
    """A stored message, already redacted (#69). A message is found by its id and its time.

    `provider` and `model` are set for what a model wrote.
    """

    id: int
    created_at: datetime
    conversation_id: int
    role: MessageRole
    content: str
    provider: str | None = None
    model: str | None = None
