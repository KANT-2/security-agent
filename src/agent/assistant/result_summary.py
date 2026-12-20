from pydantic import BaseModel, Field


class ResultSummary(BaseModel):
    """Give your note on the results."""

    summary: str = Field(description="The note, in two to five sentences.", max_length=2000)
