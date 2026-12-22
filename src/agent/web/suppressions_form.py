from pydantic import BaseModel, Field

from agent.scan import MAX_SUPPRESSION, SuppressionTarget

# More than a kernel has: a package's vulnerabilities are hidden together.
MOST_TOGETHER = 10_000


class SuppressionsForm(BaseModel):
    """Results an administrator hides together on one server, such as a package's (AGT-04)."""

    kind: SuppressionTarget
    targets: list[str] = Field(min_length=1, max_length=MOST_TOGETHER)
    server: str
    reason: str = Field(max_length=1000)
    days: int = Field(ge=1, le=MAX_SUPPRESSION.days)
