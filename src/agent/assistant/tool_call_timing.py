from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class ToolCallTiming:
    """When one tool call of a turn ran, before it is stored (#69).

    `error_kind` is the type name of the error the tool raised, never its message, which may hold
    a secret.
    """

    started_at: datetime
    ended_at: datetime
    error_kind: str = ""
