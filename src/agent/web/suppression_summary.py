from datetime import datetime

from pydantic import BaseModel

from agent.scan import SuppressionTarget


class SuppressionSummary(BaseModel):
    """One suppression in force: what is hidden, where, why, until when and by whom (AGT-04)."""

    id: int
    kind: SuppressionTarget
    # The id of a vulnerability, or the name of a check.
    target: str
    servers: list[str]
    reason: str
    created_by: str
    created_at: datetime
    expires_at: datetime
