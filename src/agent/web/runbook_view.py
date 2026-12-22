from pydantic import BaseModel

from agent.web.runbook_command_view import RunbookCommandView
from agent.web.runbook_step_view import RunbookStepView


class RunbookView(BaseModel):
    """The runbook of one vulnerability on one server, made by code alone (REM-01, AGT-03)."""

    advisory_id: str
    server: str
    malicious: bool
    steps: list[RunbookStepView]
    restart: list[RunbookCommandView]
    restart_notes: list[str]
    response: list[str]
