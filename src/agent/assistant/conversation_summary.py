from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class ConversationSummary:
    """A conversation in the list: its first message as title, and when it last changed."""

    thread_id: str
    title: str
    updated: datetime
