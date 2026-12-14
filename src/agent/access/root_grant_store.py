from pathlib import Path

from agent.access.root_decision import RootDecision
from agent.access.root_request import RootRequest


class RootGrantStore:
    """The user's decisions about reading files as root, with a history of their use."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def decide(self, request: RootRequest, decision: RootDecision) -> None:
        raise NotImplementedError

    def use(self, request: RootRequest, *, scheduled: bool) -> bool:
        """Return whether the file may be read now, and record the use.

        ONCE is spent by this call. Scheduled scans may only use ALWAYS.
        """
        raise NotImplementedError
