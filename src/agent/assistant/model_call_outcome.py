from enum import StrEnum
from typing import Self

from agent.assistant.failure_kind import FailureKind
from agent.assistant.model_failure_error import ModelFailureError


class ModelCallOutcome(StrEnum):
    """How one model call ended (#69). A refusal or error is never retried with another model
    (MDL-04).
    """

    ANSWER = "answer"
    REFUSAL = "refusal"
    ERROR = "error"

    @classmethod
    def of(cls, error: Exception | None) -> Self:
        """The outcome of a call that raised `error`, or answered if there is none."""
        if error is None:
            return cls.ANSWER
        if isinstance(error, ModelFailureError) and error.kind is FailureKind.REFUSAL:
            return cls.REFUSAL
        return cls.ERROR
