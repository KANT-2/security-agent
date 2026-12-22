from dataclasses import dataclass
from datetime import datetime

from agent.results import Finding, Severity
from agent.scan.suppression_target import SuppressionTarget


@dataclass(frozen=True)
class Suppression:
    """An administrator's decision to hide a result on some servers until a date (AGT-04).

    `servers` are those registered when it was made, one by one: a server registered later is
    not covered.

    With `severity` it lowers the severity of a vulnerability to that instead of hiding it, and
    `lowered_from` is the one the administrator saw. A vulnerability the data rates higher since
    is not lowered: the decision was about another rating.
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
    severity: Severity | None = None
    lowered_from: Severity | None = None

    @property
    def ends_at(self) -> datetime:
        """When it stops applying: its expiry, or its revocation if that came first."""
        if self.revoked_at is not None and self.revoked_at < self.expires_at:
            return self.revoked_at
        return self.expires_at

    def in_force(self, at: datetime) -> bool:
        return self.created_at <= at < self.ends_at

    def lowers(self, finding: Finding) -> bool:
        """Whether it lowers the severity the data gives a finding on one of its servers."""
        return (
            self.severity is not None
            and self.lowered_from is not None
            and finding.severity is not None
            and self.target == finding.advisory_id
            and self.severity.level < finding.severity.level <= self.lowered_from.level
        )
