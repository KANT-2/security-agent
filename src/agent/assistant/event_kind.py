from enum import StrEnum


class EventKind(StrEnum):
    """What happened while a turn runs. The web server sends each as an SSE event (#48)."""

    # A piece of the model's answer.
    TEXT = "text"
    # A piece of the summary of its thinking, where the provider sends one. Only shown meanwhile:
    # it is no answer and no verdict (AGT-03).
    THINKING = "thinking"
    # A tool started or ended. Only its name: arguments and results may hold server text.
    TOOL_START = "tool_start"
    TOOL_END = "tool_end"
    # The turn waits for the administrator to decide on these requests (SRV-04).
    ACTIVATION_REQUEST = "activation_request"
    # The model refused or failed. Nothing was sent to another model (MDL-04).
    MODEL_FAILURE = "model_failure"
    # The turn is over. Always the last event.
    END = "end"
