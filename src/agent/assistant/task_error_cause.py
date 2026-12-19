from enum import StrEnum


class TaskErrorCause(StrEnum):
    """Where the error of a task run came from (#78, #124 G1).

    The owner of a task decides from it whether the error counts against the input: only REQUEST
    does. The others are about the setup or the provider, not the input, so a job that keeps a
    history of attempts does not count them (12/16, #90).
    """

    # The provider refused the request itself: invalid (HTTP 400) or over the model's context.
    REQUEST = "request"
    # The call failed for a reason outside the request: the account, the key, a timeout or the
    # connection, after the provider's own retries.
    MODEL = "model"
    # The model could not be created, or its settings cannot be used. Nothing was called.
    SETUP = "setup"
