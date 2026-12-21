from typing import Literal

from pydantic import BaseModel, Field


class CheckWritingAnswer(BaseModel):
    """How the model says writing a check ended (AGT-05). Code knows whether one was saved."""

    outcome: Literal["written", "facts_missing", "cannot_tell"] = Field(
        description="written: write_check saved a check. facts_missing: a fact about the server"
        " would tell, but list_facts does not have it. cannot_tell: no fact about the server would"
    )
    reason: str = Field(description="One sentence on why")
