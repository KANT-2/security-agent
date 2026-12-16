from enum import StrEnum


class ToolCallStatus(StrEnum):
    """How a tool call ended (#69)."""

    SUCCESS = "success"
    ERROR = "error"
