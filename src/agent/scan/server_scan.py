from dataclasses import dataclass
from datetime import datetime
from uuid import UUID


@dataclass(frozen=True)
class ServerScan:
    """The latest scan of a server that an administrator started, as it is recorded (#209).

    `verdict` is the server's status once it finished, and `failure` the error's type once it
    failed. Without `ended_at` it still runs, or the web server stopped before it ended.
    """

    scan: UUID
    server: str
    started_by: str | None
    started_at: datetime
    ended_at: datetime | None = None
    verdict: str = ""
    failure: str = ""
