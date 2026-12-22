from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class ConversationSummary:
    """A conversation in the list: its first message as title, and when it last changed.

    `work_server` is the server of a remediation conversation (REM-01).
    """

    thread_id: str
    title: str
    updated: datetime
    work_server: str | None = None
