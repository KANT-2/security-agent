from pydantic import BaseModel


class WorkOutputForm(BaseModel):
    """What an administrator lets the model read of a command's output (REM-01)."""

    text: str
