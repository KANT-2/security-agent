from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class LoggedConversation:
    """A user's conversation as stored (#69). `thread_id` names it in the checkpointer (#46).

    `main` marks the user's main conversation, where scheduled jobs post results (WEB-02), and
    `delivered_result_id` is the latest of those results given to the model.
    `work_server` is the server of a remediation conversation, fixed when it was made (REM-01).
    """

    id: int
    user_id: int
    title: str
    thread_id: str
    created_at: datetime
    archived_at: datetime | None = None
    main: bool = False
    delivered_result_id: int | None = None
    work_server: str | None = None
