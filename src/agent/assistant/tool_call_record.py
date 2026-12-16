from dataclasses import dataclass
from datetime import datetime
from typing import Any

from agent.assistant.tool_call_status import ToolCallStatus


@dataclass(frozen=True)
class ToolCallRecord:
    """One tool call of a model's message (#69).

    `message_id` and `message_at` name the message that asked for it. `error_kind` is the type
    name of the error, never its message, which may hold a secret.
    """

    message_id: int
    message_at: datetime
    tool: str
    arguments: dict[str, Any]
    result: str
    status: ToolCallStatus
    started_at: datetime
    ended_at: datetime
    error_kind: str = ""
