from dataclasses import dataclass

from agent.assistant.check_writing_result import CheckWritingResult
from agent.assistant.classified_event import ClassifiedEvent


@dataclass(frozen=True)
class ClassificationRun:
    """What one classification of new vulnerabilities did (AGT-05).

    `classified` is the event and what classifying it did, and `writing` the checks written after
    it, or None if that failed or was not asked for. `message` is the text code wrote for
    it, as it was posted and sent. `posted` counts the users it was posted to, in their main
    conversations (WEB-02), and `channels` are the notification channels it was sent to.
    """

    classified: ClassifiedEvent
    message: str
    posted: int = 0
    channels: tuple[str, ...] = ()
    writing: CheckWritingResult | None = None
