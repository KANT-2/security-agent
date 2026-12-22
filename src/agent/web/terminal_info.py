from uuid import UUID

from pydantic import BaseModel


class TerminalInfo(BaseModel):
    """A shell that was opened (REM-02)."""

    id: UUID
