from datetime import datetime

from pydantic import BaseModel

from agent.results import ServerReport, Status
from agent.scan import ScanStage
from agent.web.root_file import RootFile
from agent.web.server_scan_state import ServerScanState


class ServerScanView(BaseModel):
    """The latest scan an administrator started of a server (#209).

    `report` is what it found, made by code (AGT-03). It is None while it runs, and once the web
    server was started again: the verdict stays. `failure` is the type of the error, never its
    message. `root_files` could only be read with the user's leave (SRV-05).
    """

    state: ServerScanState
    stage: ScanStage | None = None
    started_by: str | None = None
    started_at: datetime
    ended_at: datetime | None = None
    verdict: Status | None = None
    failure: str | None = None
    report: ServerReport | None = None
    root_files: list[RootFile] = []
