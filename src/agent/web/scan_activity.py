from datetime import datetime

from pydantic import BaseModel


class ScanActivity(BaseModel):
    """What the scheduled scan does, shown above the main conversation (WEB-02, OPS-01).

    `interval_hours` is None when this web server runs no scheduled scans. `next_at` is when the
    next is due, None before the first. `running` is true from a scan's start until it ends;
    `last_failure` is the type of the error the latest ended scan failed with, or empty.
    """

    servers: int
    interval_hours: float | None
    running: bool
    next_at: datetime | None
    last_started_at: datetime | None
    last_ended_at: datetime | None
    last_failure: str
