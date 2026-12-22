from dataclasses import dataclass
from datetime import datetime

from agent.results.check_result import CheckResult
from agent.results.finding import Finding
from agent.results.status import Status
from agent.results.suppressed_result import SuppressedResult
from agent.results.unknown import Unknown


@dataclass(frozen=True)
class ServerReport:
    """The verdicts on one server. `collected_at` is when the snapshot they come from was taken.

    `not_covered` lists software that was found but that nothing here can check (CHK-07). It is
    told apart from `unknowns`, and does not change the status.

    `nvd_checked` names the packages matched against NVD, as name and version (#108). NVD has no
    product data for many CVEs, and those cannot be found: the report says so once. It does not
    change the status either.

    `only_checks` marks a report of a check run by itself: nothing else on the server was looked
    at, so its status is that check's and says nothing of the server as a whole (CHK-04).

    `suppressed` tells which of the findings and vulnerable checks an administrator hides from the
    alerts (AGT-04). They are still among them, and still count for the status.
    """

    server: str
    findings: tuple[Finding, ...] = ()
    check_results: tuple[CheckResult, ...] = ()
    unknowns: tuple[Unknown, ...] = ()
    collected_at: datetime | None = None
    not_covered: tuple[Unknown, ...] = ()
    nvd_checked: tuple[str, ...] = ()
    only_checks: bool = False
    suppressed: tuple[SuppressedResult, ...] = ()

    @property
    def status(self) -> Status:
        """VULNERABLE if anything is, else UNKNOWN if anything could not be checked, else OK."""
        statuses = {result.status for result in self.check_results}
        if self.findings or Status.VULNERABLE in statuses:
            return Status.VULNERABLE
        if self.unknowns or Status.UNKNOWN in statuses:
            return Status.UNKNOWN
        return Status.OK
