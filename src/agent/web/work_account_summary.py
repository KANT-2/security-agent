from pydantic import BaseModel


class WorkAccountSummary(BaseModel):
    """A server's work account, None throughout if it has none (REM-01).

    `unlocked` says whether the administrator who asks has opened its key.
    """

    user: str | None = None
    authorized_key: str | None = None
    unlocked: bool = False
