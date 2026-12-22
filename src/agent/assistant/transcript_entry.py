from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from agent.assistant.posted_result import PostedResult
from agent.assistant.transcript_part import TranscriptPart
from agent.results import ServerReport


@dataclass(frozen=True)
class TranscriptEntry:
    """One message of the user, one answer of the agent with the tools it ran in order, or a
    result a scheduled job posted in a main conversation (WEB-02).

    A result has no parts: `result` holds it, `result_id` names it and `posted_at` is when it
    was posted. An answer's `reports` are the verdicts its tools made, in order, as code made them
    (AGT-03): shown apart from its text. `contradicts` is whether the text it ends with seems to
    call something safe that they do not (SafetyClaims).
    """

    role: Literal["user", "agent", "result"]
    parts: tuple[TranscriptPart, ...]
    result: PostedResult | None = None
    result_id: int | None = None
    posted_at: datetime | None = None
    reports: tuple[ServerReport, ...] = ()
    contradicts: bool = False
