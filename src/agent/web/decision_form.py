from pydantic import BaseModel

from agent.assistant import Triage


class DecisionForm(BaseModel):
    """The answer an administrator sets for a vulnerability, with an optional note (#65)."""

    triage: Triage
    note: str | None = None
