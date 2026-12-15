from enum import StrEnum


class StreamEventKind(StrEnum):
    TEXT = "text"
    TOOL_STARTED = "tool_started"
    TOOL_FINISHED = "tool_finished"
    DONE = "done"
