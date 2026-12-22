from typing import Annotated

from pydantic import BaseModel, Field

from agent.web.suppressions_form import MOST_TOGETHER


class RevocationsForm(BaseModel):
    """The suppressions an administrator ends together, such as those one decision made (AGT-04)."""

    ids: list[Annotated[int, Field(ge=1, le=2**63 - 1)]] = Field(
        min_length=1, max_length=MOST_TOGETHER
    )
