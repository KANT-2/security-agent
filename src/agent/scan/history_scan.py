from dataclasses import dataclass
from datetime import datetime

from agent.results import Status
from agent.scan.history_change import HistoryChange
from agent.scan.look_action import LookAction
from agent.snapshots import ServerChangeKind


@dataclass(frozen=True)
class HistoryScan:
    """One scan of a server whose results were stored, and what it changed (#209).

    A scheduled one has the `action` it took, and the `reason` if it collected the server again.
    Without an action it is from before that was recorded. An administrator's (`manual`) always
    collects; `ended` is False if no end of it is recorded.

    `changes` holds the first of them, and `more` how many it leaves out.
    """

    at: datetime
    manual: bool = False
    started_by: str | None = None
    action: LookAction | None = None
    reason: ServerChangeKind | None = None
    ended: bool = True
    verdict: Status | None = None
    failure: str = ""
    changes: tuple[HistoryChange, ...] = ()
    more: int = 0
