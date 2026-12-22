from pydantic import BaseModel

from agent.web.runbook_target import RunbookTarget


class RunbookList(BaseModel):
    """What there is to fix on a server, as the last stored scans found it (REM-01).

    `unsettled` says why there may be more: an empty list alone does not make a server safe
    (CHK-04).
    """

    vulnerabilities: list[RunbookTarget]
    unsettled: str | None
