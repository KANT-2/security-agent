from pydantic import BaseModel, Field

from agent.results import Severity
from agent.scan import MAX_SUPPRESSION


class LoweringForm(BaseModel):
    """A severity an administrator lowers on some servers, why, and for how many days (AGT-04).

    `lowered_from` is the severity the page showed, so a decision never applies to another one.
    """

    target: str
    severity: Severity
    lowered_from: Severity
    servers: list[str] = Field(min_length=1)
    reason: str = Field(max_length=1000)
    days: int = Field(ge=1, le=MAX_SUPPRESSION.days)
