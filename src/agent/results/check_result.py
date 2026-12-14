from dataclasses import dataclass

from agent.results.status import Status
from agent.results.unknown import Unknown


@dataclass(frozen=True)
class CheckResult:
    """The verdict of one check on one server. `unknown` is set when the status is UNKNOWN."""

    server: str
    check: str
    status: Status
    detail: str = ""
    unknown: Unknown | None = None
