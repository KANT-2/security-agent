from datetime import datetime

from pydantic import BaseModel

from agent.assistant import Triage


class DecisionSummary(BaseModel):
    """An answer an administrator set for a vulnerability: never the note (#67)."""

    triage: Triage
    decided_by: str
    at: datetime
