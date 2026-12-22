from pydantic import BaseModel


class WorkConversationForm(BaseModel):
    """The registered server a remediation conversation is for (REM-01)."""

    server: str
