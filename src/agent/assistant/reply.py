from dataclasses import dataclass
from typing import Any

from agent.results import ServerReport


@dataclass(frozen=True)
class Reply:
    """An answer, or requests the administrator has to decide on before `Assistant.resume`.

    Each activation request has the keys check, version, source and server (SRV-04). The model may
    ask for several in one turn.

    `reports` are the verdicts the tools made in this run. Show them apart from the text: they come
    from code, and stay as they are whatever the model wrote (AGT-03). `stop_reason` is set when a
    prehook stopped the turn before the model was called (#45).
    """

    text: str = ""
    activation_requests: tuple[dict[str, Any], ...] = ()
    reports: tuple[ServerReport, ...] = ()
    stop_reason: str = ""
