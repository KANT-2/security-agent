from pydantic import BaseModel


class WorkOutputText(BaseModel):
    """What a command printed so far. The beginning is missing if `cut` (REM-01)."""

    text: str
    cut: bool
