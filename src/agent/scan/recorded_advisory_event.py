from dataclasses import dataclass
from datetime import datetime

from agent.scan.advisory_event_kind import AdvisoryEventKind
from agent.scan.affected_package import AffectedPackage


@dataclass(frozen=True)
class RecordedAdvisoryEvent:
    """An event as the event record keeps it (#63), for the administrator to read.

    `new`, `kev` and `malicious` are the advisory IDs of the event, in its order. The records
    themselves stay in the vulnerability data. `affected` says where each was found, grouped by
    vulnerability in the order of new, kev and malicious. Text is kept with NUL and lone
    surrogates replaced, as the classification history keeps it (#65). Servers are registered
    names; there is no server address field (SEC-04).
    """

    id: int
    at: datetime
    kind: AdvisoryEventKind
    new: tuple[str, ...] = ()
    kev: tuple[str, ...] = ()
    malicious: tuple[str, ...] = ()
    affected: tuple[AffectedPackage, ...] = ()

    def category(self, advisory_id: str) -> str | None:
        """Which list holds the vulnerability: new, kev or malicious, or None if none does."""
        for name, ids in (("new", self.new), ("kev", self.kev), ("malicious", self.malicious)):
            if advisory_id in ids:
                return name
        return None

    def affected_by(self, advisory_id: str) -> tuple[AffectedPackage, ...]:
        """Where the vulnerability was found, as the event was recorded."""
        return tuple(package for package in self.affected if package.advisory_id == advisory_id)
