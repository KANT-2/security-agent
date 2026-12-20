from pydantic import BaseModel

from agent.web.scan_activity import ScanActivity


class MainConversationInfo(BaseModel):
    """The user's main conversation, where scheduled scans post results (WEB-02).

    `latest_result_id` grows with each result posted: the screen compares it with the latest
    it showed to tell that something new is there.
    """

    thread_id: str
    latest_result_id: int | None
    activity: ScanActivity
