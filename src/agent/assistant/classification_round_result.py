from dataclasses import dataclass, field

from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.round_stop import RoundStop
from agent.assistant.unclassified import Unclassified


@dataclass(frozen=True)
class ClassificationRoundResult:
    """What one classification round did with each vulnerability (#66). Each is in one place.

    `unclassified` failed this round and is asked again next round. `needs_person` failed too
    many times in a row with the same fingerprint and is not asked again until the fingerprint
    changes or the administrator asks for it to be asked again (#66). `not_asked` are the
    advisory IDs left for the next round, and `stopped` says why. The findings of version
    matching and their alerts do not depend on any of this (AGT-05). `asked` counts the
    vulnerabilities the model was asked about.
    """

    classified: tuple[ClassificationAttempt, ...] = ()
    unclassified: tuple[Unclassified, ...] = ()
    needs_person: tuple[Unclassified, ...] = ()
    not_asked: tuple[str, ...] = ()
    stopped: RoundStop | None = None
    asked: int = field(default=0, compare=False)
