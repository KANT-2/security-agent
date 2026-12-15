from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Reply:
    """An answer, or requests the user has to settle before `Assistant.resume`.

    Each request has an `id` and a `type`:
    - "activation": check, version, source and server. The administrator decides through the
      check store; any answer given for it is ignored (SRV-04, SEC-06).
    - "question": question, options (each with a label and a description) and multi_select.
      Its answer is a list of the chosen labels or typed text.
    """

    text: str = ""
    requests: tuple[dict[str, Any], ...] = ()
