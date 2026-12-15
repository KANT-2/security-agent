from dataclasses import dataclass
from typing import Any

from agent.results import ServerReport


@dataclass(frozen=True)
class Reply:
    """An answer, or requests the administrator has to decide on before `Assistant.resume`.

    Each request has an `id` to answer it by and a `type`. An "activation" request also has check,
    version, source and server (SRV-04); the model may ask for several in one turn. The field keeps
    its name, though a request of another type, such as a question, comes in it too.

    `reports` are the verdicts the tools made in this run. Show them apart from the text: they come
    from code, and stay as they are whatever the model wrote (AGT-03). `stop_reason` is set when a
    prehook stopped the turn before the model was called (#45).
    """

    text: str = ""
    activation_requests: tuple[dict[str, Any], ...] = ()
    reports: tuple[ServerReport, ...] = ()
    stop_reason: str = ""
