from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from agent.checks.check import Check
from agent.results import Status


@dataclass(frozen=True)
class WaitingDraft:
    """A version by the model that waits for an administrator to decide on it (SRV-04).

    `written_by` is the login of the user who had it written, or None if nobody asked for it, as
    one written automatically (AGT-05). `needs_trial` tells that no administrator has seen its
    verdict on a server yet, so it cannot be activated before. `verdicts` counts the servers by
    the latest verdict on each, those code ran included. For administrators only, never for the
    model (AGT-04).
    """

    check: Check
    written_at: datetime
    written_by: str | None = None
    needs_trial: bool = True
    verdicts: Mapping[Status, int] = field(default_factory=dict)
