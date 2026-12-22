from dataclasses import dataclass

from agent.results import Severity


@dataclass(frozen=True)
class PlaceStanding:
    """One server that has a package with open vulnerabilities (WEB-01).

    `advisory_id` names one of them there, a fixable and severe one first, to open its fix.
    """

    server: str
    advisory_id: str
    severity: Severity | None
    fixable: bool
    vulnerabilities: int
