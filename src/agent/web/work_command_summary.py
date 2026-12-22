from datetime import datetime

from pydantic import BaseModel

from agent.remediation import WorkCommandState


class WorkCommandSummary(BaseModel):
    """A command proposed for a server, whole, for an administrator to decide on (REM-01).

    `reason` is the model's own words, or code's with `from_runbook`. `unusual` names the characters outside ASCII, and
    `long_gap` says that text follows a long run of blanks. `overdue` says that it has run for
    more than half an hour: nothing stops it.
    """

    id: int
    server: str
    account: str
    command: str
    reason: str
    proposed_at: datetime
    state: WorkCommandState
    unusual: list[str]
    long_gap: bool
    overdue: bool
    decided_by: str | None
    decided_at: datetime | None
    exit_code: int | None
    ended_at: datetime | None
    from_runbook: bool
