from dataclasses import dataclass
from typing import Any

from agent.assistant.event_kind import EventKind
from agent.assistant.failure_kind import FailureKind
from agent.results import ServerReport


@dataclass(frozen=True)
class StreamEvent:
    """One event of a streamed turn (#48). Only the fields of its kind are set.

    - TEXT: `text`
    - TOOL_START, TOOL_END: `tool`, the name only
    - ACTIVATION_REQUEST: `activation_requests`, as in Reply, each with its `id` and `type`. Their
      source was written by the model, so show it as text, never as HTML (SEC-06).
    - MODEL_FAILURE: `failure` and `reason`
    - END: `reports`, the verdicts the tools made, and `stop_reason` if a prehook stopped the turn
    """

    kind: EventKind
    text: str = ""
    tool: str = ""
    activation_requests: tuple[dict[str, Any], ...] = ()
    failure: FailureKind | None = None
    reason: str = ""
    reports: tuple[ServerReport, ...] = ()
    stop_reason: str = ""
