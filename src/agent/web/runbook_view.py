from pydantic import BaseModel

from agent.results import Unknown
from agent.web.affected_server import AffectedServer
from agent.web.runbook_command_view import RunbookCommandView
from agent.web.runbook_step_view import RunbookStepView


class RunbookView(BaseModel):
    """The runbook of one vulnerability on one server, made by code alone (REM-01, AGT-03).

    `others` are the other servers that have it, and `not_known` those that may: they were not
    judged, or not in full (CHK-04).
    """

    advisory_id: str
    server: str
    malicious: bool
    steps: list[RunbookStepView]
    restart: list[RunbookCommandView]
    restart_notes: list[str]
    response: list[str]
    others: list[AffectedServer]
    not_known: list[Unknown]
