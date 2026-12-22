from enum import StrEnum


class FailureKind(StrEnum):
    REFUSAL = "refusal"
    ERROR = "error"
    # The turn called the model as often as one may (ModelCallsMiddleware).
    LIMIT = "limit"
