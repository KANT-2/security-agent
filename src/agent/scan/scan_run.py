from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class ScanRun:
    """The latest scheduled scan (OPS-01): when it began, and when and how it ended if it has.

    `failure` is the error's type when it failed, and empty otherwise.
    """

    started_at: datetime
    ended_at: datetime | None = None
    failure: str = ""
