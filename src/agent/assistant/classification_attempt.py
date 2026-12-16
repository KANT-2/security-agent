from dataclasses import dataclass

from agent.assistant.attempt_kind import AttemptKind
from agent.assistant.classification_answer import ClassificationAnswer

# How much of an invalid reply is kept for the administrator to read (#66).
RETURNED_TEXT_LIMIT = 2000


@dataclass(frozen=True)
class ClassificationAttempt:
    """One attempt to classify one vulnerability, as kept in the classification history (#65).

    Each kind keeps only its own field. An invalid reply keeps the first 2,000 characters the
    model returned; it is the model's writing, so it is shown as plain text (SEC-06). A refusal
    keeps the refusal reason. An error keeps only the type name: its message may hold an
    address or a key.
    """

    advisory_id: str
    fingerprint: str
    kind: AttemptKind
    answer: ClassificationAnswer | None = None
    returned_text: str | None = None
    refusal_reason: str | None = None
    error_type: str | None = None

    @classmethod
    def answered(
        cls, advisory_id: str, fingerprint: str, answer: ClassificationAnswer
    ) -> "ClassificationAttempt":
        return cls(advisory_id, fingerprint, AttemptKind.ANSWER, answer=answer)

    @classmethod
    def invalid(cls, advisory_id: str, fingerprint: str, returned: str) -> "ClassificationAttempt":
        text = returned[:RETURNED_TEXT_LIMIT]
        return cls(advisory_id, fingerprint, AttemptKind.INVALID, returned_text=text)

    @classmethod
    def refused(cls, advisory_id: str, fingerprint: str, reason: str) -> "ClassificationAttempt":
        return cls(advisory_id, fingerprint, AttemptKind.REFUSAL, refusal_reason=reason)

    @classmethod
    def failed(cls, advisory_id: str, fingerprint: str, error: str) -> "ClassificationAttempt":
        return cls(advisory_id, fingerprint, AttemptKind.ERROR, error_type=error)
