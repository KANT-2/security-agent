from abc import ABC, abstractmethod
from collections.abc import Sequence

from agent.assistant.classification_attempt import ClassificationAttempt


class AttemptHistory(ABC):
    """The classification history: every attempt, added and never changed (#65).

    The classification store implements it once the history table is decided (#38).
    """

    @abstractmethod
    def attempts(self, advisory_id: str, fingerprint: str) -> Sequence[ClassificationAttempt]:
        """The attempts for this vulnerability and fingerprint, oldest first.

        Only those since the administrator last asked for it to be asked again (#66), so that a
        vulnerability waiting for a person is asked once more.
        """

    @abstractmethod
    def add(self, attempt: ClassificationAttempt) -> None: ...
