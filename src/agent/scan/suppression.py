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

    @property
    def ends_at(self) -> datetime:
        """When it stops applying: its expiry, or its revocation if that came first."""
        if self.revoked_at is not None and self.revoked_at < self.expires_at:
            return self.revoked_at
        return self.expires_at

    def in_force(self, at: datetime) -> bool:
        return self.created_at <= at < self.ends_at
