from enum import StrEnum


class TaskResultKind(StrEnum):
    """How one run of a task ended (#78). Only ANSWER carries an answer."""

    ANSWER = "answer"
    # The provider refused. No other model is asked (MDL-04).
    REFUSAL = "refusal"
    # The call failed, e.g. a timeout after the provider's own retries.
    ERROR = "error"
    # The model answered, but not in the shape of the answer.
    INVALID = "invalid"
    # No model is set for tasks, so nothing was asked.
    NO_MODEL = "no_model"
    # A prehook stopped the run before the model was called, e.g. the token budget.
    STOPPED = "stopped"
