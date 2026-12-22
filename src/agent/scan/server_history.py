from dataclasses import dataclass
from datetime import datetime

from agent.scan.history_scan import HistoryScan
from agent.scan.history_suppression import HistorySuppression


@dataclass(frozen=True)
class ServerHistory:
    """A part of a server's history, newest first (#209).

    `before` is the time to ask for the part before this one, and None at the end.
    """

    scans: tuple[HistoryScan, ...] = ()
    suppressions: tuple[HistorySuppression, ...] = ()
    before: datetime | None = None
