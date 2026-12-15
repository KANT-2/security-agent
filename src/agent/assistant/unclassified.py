from dataclasses import dataclass

from agent.assistant.failure_kind import FailureKind


@dataclass(frozen=True)
class Unclassified:
    """A vulnerability the model refused or failed to sort.

    It keeps its findings and gets no default answer. It waits for another try, which the user
    starts, with the same or another model (MDL-04).
    """

    advisory_id: str
    kind: FailureKind
    reason: str
