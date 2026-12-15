from dataclasses import dataclass

from agent.assistant.classification import Classification
from agent.assistant.unclassified import Unclassified
from agent.scan import Event


@dataclass(frozen=True)
class ClassifiedEvent:
    """What became of the vulnerabilities of one event. Each is in exactly one of the two."""

    event: Event
    classifications: tuple[Classification, ...] = ()
    unclassified: tuple[Unclassified, ...] = ()
