from dataclasses import dataclass

from agent.assistant.classified_event import ClassifiedEvent


@dataclass(frozen=True)
class ClassificationRun:
    """What one run of `vuln-agent classify` did (AGT-05 steps 1-3 and 6).

    `classified` is the event and what classifying it did. `message` is the text code wrote for
    it, as it was posted and sent. `posted` counts the users it was posted to, in their main
    conversations (WEB-02), and `channels` are the notification channels it was sent to.
    """

    classified: ClassifiedEvent
    message: str
    posted: int = 0
    channels: tuple[str, ...] = ()
