from enum import StrEnum


class HistoryChangeKind(StrEnum):
    """What kind of result changed between two scans (#209)."""

    MALICIOUS = "malicious"
    VULNERABILITY = "vulnerability"
    CHECK = "check"
    UNKNOWN = "unknown"
