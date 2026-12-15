from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Reply:
    """An answer, or requests the administrator has to decide on before `Assistant.resume`.

    Each activation request has the keys check, version, source and server (SRV-04). The model may
    ask for several in one turn.
    """

    text: str = ""
    activation_requests: tuple[dict[str, Any], ...] = ()
