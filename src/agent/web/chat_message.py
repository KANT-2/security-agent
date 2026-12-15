from pydantic import Field

from agent.web.model_choice import ModelChoice


class ChatMessage(ModelChoice):
    """A message for the assistant, and the model the user picked for it (MDL-01)."""

    text: str = Field(min_length=1)
