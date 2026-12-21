from datetime import datetime

from pydantic import BaseModel


class DraftSummary(BaseModel):
    """One draft in the administrators' list (SRV-04). Its source and verdicts come with the
    check itself, as before every activation."""

    name: str
    version: int
    # The vulnerabilities it is about. It runs only where matching finds one of them (CHK-03).
    advisories: list[str]
    written_at: datetime
    # The login of who had it written. None if nobody asked, as for an automatic one (AGT-05).
    written_by: str | None
    # Whether an administrator has to try it on a server before it can be activated.
    needed: bool
    # How many servers each verdict was seen on, the latest on each.
    verdicts: dict[str, int]
