from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from agent.results.check_result import CheckResult
from agent.results.finding import Finding
from agent.results.status import Status


@dataclass(frozen=True)
class SuppressedResult:
    """What an administrator hides from the alerts on a server until a date (AGT-04).

    It covers the findings of an advisory, by its id, or the vulnerable verdict of a check, by its
    name. A suppression changes no verdict: what it covers stays in the report, and is only shown
    apart, with who hid it, why and until when.
    """

    kind: Literal["advisory", "check"]
    target: str
    until: datetime
    reason: str = ""
    suppressed_by: str = ""

    def covers(self, result: Finding | CheckResult) -> bool:
        if isinstance(result, Finding):
            return self.kind == "advisory" and result.advisory_id == self.target
        return (
            self.kind == "check"
            and result.check == self.target
            and result.status is Status.VULNERABLE
        )
