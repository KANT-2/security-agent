from enum import StrEnum


class TaskOutcome(StrEnum):
    """How a task ended."""

    ANSWER = "answer"
    # Waiting for the administrator to decide on activation requests (SRV-04).
    ACTIVATION_REQUEST = "activation_request"
    # A prehook stopped the task before the model was called.
    STOPPED = "stopped"
    # The model refused or failed, or something else raised.
    FAILED = "failed"
    # A task's answer was not in the shape it asked for (#78).
    INVALID = "invalid"
