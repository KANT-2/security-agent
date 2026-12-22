from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from agent.results import Severity
from agent.scan.suppression_target import SuppressionTarget


@dataclass(frozen=True)
class HistorySuppression:
    """When an administrator suppressed a result on a server, or when that ended (#209, AGT-04).

    With `severity` the administrator lowered the severity to it instead (#39).

    `login` is who made or revoked it, and None when it expired by itself.
    """

    at: datetime
    event: Literal["made", "revoked", "expired"]
    target_kind: SuppressionTarget
    target: str
    reason: str
    until: datetime
    login: str | None = None
    severity: Severity | None = None
