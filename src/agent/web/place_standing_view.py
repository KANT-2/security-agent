from pydantic import BaseModel

from agent.results import Severity


class PlaceStandingView(BaseModel):
    """One server that has a package to fix, and a vulnerability of it to open there (WEB-01)."""

    server: str
    advisory_id: str
    severity: Severity | None
    fixable: bool
    vulnerabilities: int
