from dataclasses import dataclass

from agent.results.exposure import Exposure
from agent.results.fix_status import FixStatus
from agent.results.severity import Severity


@dataclass(frozen=True)
class Finding:
    """One known vulnerability, or malicious package, on one server.

    `severity` is how the data rates it, or None if it does not (#39). When an administrator
    lowered it on the server, it is the lowered one and `lowered_from` the data's (AGT-04).

    `exposure` is whether what it is in runs on the server, or None if that is not known (#99).
    """

    server: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str
    fix: FixStatus
    fixed_version: str | None = None
    location: str | None = None
    malicious: bool = False
    severity: Severity | None = None
    lowered_from: Severity | None = None
    exposure: Exposure | None = None

    @property
    def severity_text(self) -> str:
        """The severity as reports write it, or nothing if it is not rated."""
        if self.severity is None:
            return ""
        lowered = f", lowered from {self.lowered_from}" if self.lowered_from else ""
        return f"{self.severity}{lowered}"
