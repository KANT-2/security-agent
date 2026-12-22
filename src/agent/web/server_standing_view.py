from datetime import datetime

from pydantic import BaseModel

from agent.results import Severity


class ServerStandingView(BaseModel):
    """Where one server stands, as the last scans stored it (WEB-01). See ServerStanding."""

    name: str
    # None if no scan has saved its results: nothing is known of it then (CHK-04).
    judged_at: datetime | None
    to_fix: int
    malicious: bool
    severity: Severity | None
    unknowns: int
    unreachable: bool
