from dataclasses import dataclass
from typing import Any

from agent.assistant.event_kind import EventKind
from agent.assistant.failure_kind import FailureKind
from agent.assistant.tool_outcome import ToolOutcome
from agent.results import ServerReport


@dataclass(frozen=True)
class StreamEvent:
    """One event of a streamed turn (#48). Only the fields of its kind are set.

    - TEXT, THINKING: `text`
    - TOOL_START, TOOL_END: `tool`, the name only. TOOL_END also has the `outcome`: a result, an
      empty result or a failure, never the result itself
    - ACTIVATION_REQUEST: `activation_requests`, as in Reply, each with its `id` and `type`. Their
      source was written by the model, so show it as text, never as HTML (SEC-06).
    - MODEL_FAILURE: `failure` and `reason`
    - END: `reports`, the verdicts the tools made, `stop_reason` if a prehook stopped the turn, and
      `contradicts` if the answer seems to call something safe that they do not (SafetyClaims)
    """

    kind: EventKind
    text: str = ""
    tool: str = ""
    outcome: ToolOutcome | None = None
    activation_requests: tuple[dict[str, Any], ...] = ()
    failure: FailureKind | None = None
    reason: str = ""
    reports: tuple[ServerReport, ...] = ()
    stop_reason: str = ""
    contradicts: bool = False
