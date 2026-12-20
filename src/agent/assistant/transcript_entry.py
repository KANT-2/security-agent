from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from agent.assistant.posted_result import PostedResult
from agent.assistant.transcript_part import TranscriptPart


@dataclass(frozen=True)
class TranscriptEntry:
    """One message of the user, one answer of the agent with the tools it ran in order, or a
    result a scheduled job posted in a main conversation (WEB-02).

    A result has no parts: `result` holds it, `result_id` names it and `posted_at` is when it
    was posted.
    """

    role: Literal["user", "agent", "result"]
    parts: tuple[TranscriptPart, ...]
    result: PostedResult | None = None
    result_id: int | None = None
    posted_at: datetime | None = None
