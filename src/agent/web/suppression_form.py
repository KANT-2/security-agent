from pydantic import BaseModel, Field

from agent.scan import MAX_SUPPRESSION, SuppressionTarget


class SuppressionForm(BaseModel):
    """A result an administrator hides on some servers, why, and for how many days (AGT-04)."""

    kind: SuppressionTarget
    target: str
    servers: list[str] = Field(min_length=1)
    reason: str = Field(max_length=1000)
    days: int = Field(ge=1, le=MAX_SUPPRESSION.days)
