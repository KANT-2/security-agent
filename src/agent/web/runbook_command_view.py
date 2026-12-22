from pydantic import BaseModel

from agent.remediation import HeldBack, RunbookCommandKind
from agent.web.work_command_summary import WorkCommandSummary


class RunbookCommandView(BaseModel):
    """One command of a runbook. `position` names it when it is prepared to run (REM-01).

    `held` says why it can only be copied. `latest` is what became of it the last time.
    """

    position: int
    kind: RunbookCommandKind
    text: str
    held: HeldBack | None
    latest: WorkCommandSummary | None
