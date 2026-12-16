from pydantic import BaseModel


class ModelSummary(BaseModel):
    """A model the user can pick, and where it sends what the user writes. No keys (WEB-01)."""

    id: str
    """'<provider>:<model ID>', as the chat routes take it."""
    available: bool | None
    name: str
    provider: str
    provider_label: str
    destination: str
    efforts: list[str]
    """Reasoning effort levels, from the least reasoning to the most. Empty if none can be picked."""
    default_effort: str | None
    """The level used when none is picked, or None if the provider does not say."""
