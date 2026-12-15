from dataclasses import dataclass

from agent.assistant.reply import Reply
from agent.assistant.stream_event_kind import StreamEventKind


@dataclass(frozen=True)
class StreamEvent:
    """A part of a turn, in the order it happened (WEB-01).

    TEXT carries a piece of the model's answer in `text`. TOOL_STARTED and TOOL_FINISHED carry only
    the tool's name in `tool`, never its arguments or result. DONE comes last, with the `reply`.
    """

    kind: StreamEventKind
    text: str = ""
    tool: str = ""
    reply: Reply | None = None
