from enum import StrEnum


class ModelCallOutcome(StrEnum):
    """How one model call ended (#69). A refusal or error is never retried with another model
    (MDL-04).
    """

    ANSWER = "answer"
    REFUSAL = "refusal"
    ERROR = "error"
