from dataclasses import dataclass
from datetime import datetime

from agent.results import Severity


@dataclass(frozen=True)
class ServerStanding:
    """Where one registered server stands, from what the last scans stored (WEB-01).

    - `judged_at`: when a scan last saved its results. None if none did since it was registered:
      nothing is known then, and `to_fix` of 0 does not make it safe (CHK-04).
    - `to_fix`: how many packages have open vulnerabilities, and checks found vulnerable, without
      what administrators suppressed.
    - `severity`: the highest of them. A check has none.
    - `unknowns`: how many things the last scans could not find out.
    - `unreachable`: whether one of those is that the server could not be connected to.
    """

    server: str
    judged_at: datetime | None
    to_fix: int
    malicious: bool
    severity: Severity | None
    unknowns: int
    unreachable: bool
