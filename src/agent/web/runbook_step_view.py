from pydantic import BaseModel

from agent.web.runbook_command_view import RunbookCommandView


class RunbookStepView(BaseModel):
    """How to fix one package of a server. `fixed_version` is None without a fix (REM-01)."""

    package: str
    installed_version: str
    fixed_version: str | None
    notes: list[str]
    commands: list[RunbookCommandView]
