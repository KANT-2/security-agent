from pydantic import BaseModel


class RunbookExplanationForm(BaseModel):
    """Which runbook of a server to have explained (#209)."""

    advisory_id: str
