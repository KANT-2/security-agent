from dataclasses import dataclass
from datetime import datetime

from agent.remediation.work_command_state import WorkCommandState


@dataclass(frozen=True)
class WorkCommand:
    """A command proposed for one server, and what became of it (REM-01).

    `reason` is the model's own words, or made by code when it is a runbook's command, which
    `from_runbook` says. `decided_by` is the administrator who ran or denied it.
    """

    id: int
    server: str
    account: str
    command: str
    reason: str
    proposed_at: datetime
    state: WorkCommandState
    decided_by: int | None = None
    decided_at: datetime | None = None
    exit_code: int | None = None
    ended_at: datetime | None = None
    from_runbook: bool = False
