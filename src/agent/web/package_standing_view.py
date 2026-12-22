from pydantic import BaseModel

from agent.results import Severity


class PackageStandingView(BaseModel):
    """One package to fix, over all servers (WEB-01). See PackageStanding."""

    package: str
    # The package manager of a language, or empty for a distribution's packages.
    family: str
    malicious: bool
    severity: Severity | None
    fixable: bool
    exploited: bool
    running: bool
    vulnerabilities: int
    servers: int
