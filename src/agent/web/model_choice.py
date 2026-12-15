from pydantic import BaseModel, Field


class ModelChoice(BaseModel):
    """The model the user picked to retry or continue a conversation (MDL-01, MDL-04)."""

    model: str = Field(description="'<provider>:<model ID>'")
    effort: str | None = Field(
        default=None, description="A reasoning effort level the model takes; none for its default"
    )
