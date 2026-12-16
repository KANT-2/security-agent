from dataclasses import dataclass
from datetime import datetime

from agent.scan.suppression_target import SuppressionTarget


@dataclass(frozen=True)
class Suppression:
    """An administrator's decision to hide a result on some servers until a date (AGT-04).

    `servers` are those registered when it was made, one by one: a server registered later is
    not covered.
    """

    id: int
    target_kind: SuppressionTarget
    target: str
    reason: str
    servers: tuple[str, ...]
    created_by: int
    created_at: datetime
    expires_at: datetime
    revoked_by: int | None = None
    revoked_at: datetime | None = None
