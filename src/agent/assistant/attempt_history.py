from abc import ABC, abstractmethod
from collections.abc import Sequence

from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.classification_decision import ClassificationDecision


class AttemptHistory(ABC):
    """The classification history: every attempt, added and never changed (#65).

    ClassificationStore keeps it in the database, with the answers administrators set.
    """

    @abstractmethod
    def attempts(self, advisory_id: str, fingerprint: str) -> Sequence[ClassificationAttempt]:
        """The attempts for this vulnerability and fingerprint, oldest first.

        Only those since the administrator last asked for it to be asked again (#66), so that a
        vulnerability waiting for a person is asked once more.
        """

    @abstractmethod
    def add(self, attempt: ClassificationAttempt) -> None: ...

    def decision(self, advisory_id: str) -> ClassificationDecision | None:
        """The answer an administrator set for this vulnerability, if any (#65).

        Only the latest one since the administrator last asked for it to be asked again. It is
        found by the advisory ID alone, so it stands when the question changes. A history
        without administrators has none.
        """
        return None
