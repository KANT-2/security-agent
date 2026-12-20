from abc import ABC, abstractmethod
from collections.abc import Sequence

from agent.results import ServerReport


class ChatDelivery(ABC):
    """Where the scheduled scan posts its results in the chat (WEB-02).

    It is implemented outside this module, which needs no model: the chat may add a model's
    summary, but the scan finishes without one (AGT-03).
    """

    @abstractmethod
    def can_post(self) -> bool:
        """Whether there is anyone to post to now. Without them nothing is posted."""

    @abstractmethod
    async def deliver(self, reports: Sequence[ServerReport]) -> None:
        """Post what is new. The reports hold only what the alert tells (`told_reports`).

        An error is raised only when nothing could be posted, such as when the database is down.
        """

    @abstractmethod
    async def failed(self, cause: str) -> None:
        """Post that the scheduled scan failed. `cause` is the error's type, never its message."""
