import logging
from collections.abc import Callable, Sequence

from agent.assistant.main_conversations import MainConversations
from agent.assistant.posted_result import PostedResult
from agent.assistant.result_summarizer import ResultSummarizer
from agent.results import ServerReport
from agent.scan import ChatDelivery

logger = logging.getLogger(__name__)


class MainConversationDelivery(ChatDelivery):
    """Posts the scheduled scan's results in a user's main conversation (WEB-02).

    `recipient` gives the user to post for: until sign-in is decided, the first administrator
    (WEB-01). Without one nothing is posted. The verdicts come from code; the summarizer adds a
    model's summary, or a note on why there is none (AGT-03, MDL-04).
    """

    def __init__(
        self,
        mains: MainConversations,
        recipient: Callable[[], int | None],
        summarizer: ResultSummarizer,
    ) -> None:
        self._mains = mains
        self._recipient = recipient
        self._summarizer = summarizer

    def can_post(self) -> bool:
        return self._recipient() is not None

    async def deliver(self, reports: Sequence[ServerReport]) -> None:
        user = self._recipient()
        if user is None:
            logger.info("No administrator to post the scheduled scan's results to")
            return
        summary = await self._summarizer.summarize(reports)
        result = PostedResult(tuple(reports), summary=summary.text, note=summary.note)
        self._mains.post(user, result, summary.spec if summary.text else None)

    async def failed(self, cause: str) -> None:
        user = self._recipient()
        if user is not None:
            self._mains.post(user, PostedResult(failure=cause))
