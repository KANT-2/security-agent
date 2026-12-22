from enum import StrEnum


class ScanStage(StrEnum):
    """What a running scan of one server is doing (#209)."""

    COLLECTING = "collecting"
    JUDGING = "judging"
    TELLING = "telling"
