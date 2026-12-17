from dataclasses import dataclass
from datetime import datetime

from agent.results.check_result import CheckResult
from agent.results.finding import Finding
from agent.results.status import Status
from agent.results.unknown import Unknown


@dataclass(frozen=True)
class ServerReport:
    """The verdicts on one server. `collected_at` is when the snapshot they come from was taken.

    `not_covered` lists software that was found but that nothing here can check (CHK-07). It is
    told apart from `unknowns`, and does not change the status.
    """

    server: str
    findings: tuple[Finding, ...] = ()
    check_results: tuple[CheckResult, ...] = ()
    unknowns: tuple[Unknown, ...] = ()
    collected_at: datetime | None = None
    not_covered: tuple[Unknown, ...] = ()

    @property
    def status(self) -> Status:
        """VULNERABLE if anything is, else UNKNOWN if anything could not be checked, else OK."""
        statuses = {result.status for result in self.check_results}
        if self.findings or Status.VULNERABLE in statuses:
            return Status.VULNERABLE
        if self.unknowns or Status.UNKNOWN in statuses:
            return Status.UNKNOWN
        return Status.OK
