from dataclasses import dataclass

from agent.results.status import Status
from agent.results.unknown import Unknown


@dataclass(frozen=True)
class CheckResult:
    """The verdict of one version of a check on one server.

    `unknown` is set when the status is UNKNOWN. `version` is 0 for a check that was never saved.
    """

    server: str
    check: str
    status: Status
    detail: str = ""
    unknown: Unknown | None = None
    version: int = 0
