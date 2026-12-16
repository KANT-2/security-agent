from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class LoggedConversation:
    """A user's conversation as stored (#69). `thread_id` names it in the checkpointer (#46)."""

    id: int
    user_id: int
    title: str
    thread_id: str
    created_at: datetime
    archived_at: datetime | None = None
