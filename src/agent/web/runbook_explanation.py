from typing import Literal

from pydantic import BaseModel


class RunbookExplanation(BaseModel):
    """What a model wrote about a runbook, or in `note` why there is nothing (#209, MDL-04).

    `why` names the reasons the page has its own words for.
    """

    text: str
    note: str
    why: Literal["no_model", "safety_claim"] | None
