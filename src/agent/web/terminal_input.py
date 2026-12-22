from pydantic import BaseModel, Field


class TerminalInput(BaseModel):
    """What an administrator typed or pasted in their shell (REM-02). It is kept nowhere."""

    text: str = Field(max_length=100_000)
