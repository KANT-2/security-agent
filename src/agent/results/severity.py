from collections.abc import Iterable
from enum import StrEnum


class Severity(StrEnum):
    """How bad a vulnerability is, as the vulnerability data rates it (#39).

    Code reads it from the data and never a model (AGT-03). A record without a rating has none:
    that is told as not rated, never as low (CHK-04). It changes no verdict.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def level(self) -> int:
        """1 for low to 4 for critical."""
        return list(Severity).index(self) + 1


def severity_rank(severity: Severity | None) -> int:
    """Where a severity goes in a list, critical first.

    What is not rated goes after high and before medium, so a new vulnerability nobody has rated
    yet is not hidden behind the ones known to matter little.
    """
    if severity is None:
        return 2
    return {4: 0, 3: 1, 2: 3, 1: 4}[severity.level]


def highest_severity(severities: Iterable[Severity | None]) -> Severity | None:
    """The highest of several, or None if none is rated."""
    rated = [severity for severity in severities if severity is not None]
    return max(rated, key=lambda severity: severity.level, default=None)
