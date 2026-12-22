from pydantic import BaseModel, Field


class TerminalSize(BaseModel):
    """How many characters fit in the shell on the page (REM-02)."""

    columns: int = Field(ge=2, le=500)
    rows: int = Field(ge=1, le=300)
