from pydantic import BaseModel

from agent.remediation import Restart
from agent.results import Exposure, Severity


class PackageFixView(BaseModel):
    """One package to fix on a server, with its open vulnerabilities there (REM-01)."""

    ecosystem: str
    package: str
    version: str
    location: str | None
    kernel: bool
    malicious: bool
    severity: Severity | None
    # Whether what is most in use of them runs, or None if that is not known.
    exposure: Exposure | None
    # How many have a fix to install. With one, `fixed_version` has them all.
    fixable: int
    fixed_version: str | None
    restart: Restart
    # Whose runbook to open: it takes the other fixes too.
    runbook: str
    # The vulnerabilities, as the page names them.
    advisories: list[str]
    # The ids results name them by, to suppress them or to find the one a link names.
    records: list[str]
