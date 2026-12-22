import asyncio
import logging
from collections.abc import Callable, Sequence

from agent.assistant.main_conversations import MainConversations
from agent.assistant.posted_result import PostedResult
from agent.assistant.result_summarizer import ResultSummarizer
from agent.results import ServerReport
from agent.scan import ChatDelivery

logger = logging.getLogger(__name__)


class MainConversationDelivery(ChatDelivery):
    """Posts the scheduled scan's results in the main conversation of each user who receives them
    (WEB-02).

    `recipients` gives the users to post for: every approved user who did not turn results off.
    Without one nothing is posted. The verdicts come from code; the summarizer adds a model's
    summary, or a note on why there is none (AGT-03, MDL-04). It is written once and posted to
    everyone, so a scan costs one summary however many users receive it.
    """

    def __init__(
        self,
        mains: MainConversations,
        recipients: Callable[[], Sequence[int]],
        summarizer: ResultSummarizer,
    ) -> None:
        self._mains = mains
        self._recipients = recipients
        self._summarizer = summarizer

    def can_post(self) -> bool:
        return bool(self._recipients())

    async def deliver(self, reports: Sequence[ServerReport]) -> None:
        users = await asyncio.to_thread(self._recipients)
        if not users:
            logger.info("Nobody receives the scheduled scan's results in the chat")
            return
        summary = await self._summarizer.summarize(reports)
        result = PostedResult(tuple(reports), summary=summary.text, note=summary.note)
        for user in users:
            spec = summary.spec if summary.text else None
            await asyncio.to_thread(self._mains.post, user, result, spec)

    async def failed(self, cause: str) -> None:
        for user in await asyncio.to_thread(self._recipients):
            await asyncio.to_thread(self._mains.post, user, PostedResult(failure=cause))
