from datetime import datetime

from pydantic import BaseModel


class SuppressionsMade(BaseModel):
    """How many results one decision hid, and until when (AGT-04)."""

    count: int
    expires_at: datetime
