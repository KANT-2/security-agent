import re
from dataclasses import dataclass

from agent.assistant.attempt_kind import AttemptKind
from agent.assistant.classification_answer import ClassificationAnswer

# How much of an invalid reply is kept for the administrator to read (#66).
RETURNED_TEXT_LIMIT = 2000

# PostgreSQL text cannot hold NUL, and UTF-8 cannot hold half of a surrogate pair. The model can
# write either, for example as \u0000 in a tool call's JSON. Kept as they are, they would make
# saving the attempt fail, so each becomes U+FFFD, one character for one.
_UNSTORABLE = re.compile("[\x00\ud800-\udfff]")


@dataclass(frozen=True)
class ClassificationAttempt:
    """One attempt to classify one vulnerability, as kept in the classification history (#65).

    Each kind keeps only its own field. An invalid reply keeps the first 2,000 characters the
    model returned; it is the model's writing, so it is shown as plain text (SEC-06). A refusal
    keeps the refusal reason. An error keeps only the type name: its message may hold an
    address or a key. `caused_by_request` marks an error the provider gave because of the
    request itself, such as an input that is too long, rather than the connection or the key.
    The model's text (the reason, the returned text, the refusal reason) is kept with NUL and
    lone surrogates replaced, so the history can always save it.
    """

    advisory_id: str
    fingerprint: str
    kind: AttemptKind
    answer: ClassificationAnswer | None = None
    returned_text: str | None = None
    refusal_reason: str | None = None
    error_type: str | None = None
    caused_by_request: bool = False

    def __post_init__(self) -> None:
        if self.answer is not None and self.answer.reason is not None:
            reason = _storable(self.answer.reason)
            if reason != self.answer.reason:
                object.__setattr__(
                    self, "answer", self.answer.model_copy(update={"reason": reason})
                )
        for name in ("returned_text", "refusal_reason"):
            text = getattr(self, name)
            if text is not None:
                object.__setattr__(self, name, _storable(text))

    @property
    def is_failure(self) -> bool:
        """Whether the vulnerability's question is to blame: an invalid reply, a refusal or an
        error caused by the request (12/16 decision on #90). Other errors are not its fault.
        """
        if self.kind is AttemptKind.ERROR:
            return self.caused_by_request
        return self.kind in (AttemptKind.INVALID, AttemptKind.REFUSAL)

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
    def failed(
        cls, advisory_id: str, fingerprint: str, error: str, *, caused_by_request: bool = False
    ) -> "ClassificationAttempt":
        return cls(
            advisory_id,
            fingerprint,
            AttemptKind.ERROR,
            error_type=error,
            caused_by_request=caused_by_request,
        )


def _storable(text: str) -> str:
    return _UNSTORABLE.sub("\ufffd", text)
