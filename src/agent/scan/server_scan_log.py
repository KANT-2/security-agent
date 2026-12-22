from uuid import UUID

from agent.results import Status
from agent.scan.server_scan import ServerScan
from agent.storage import Database


class ServerScanLog:
    """Who scanned which server from the page, when, and how it ended (#209).

    Rows are only added, split by month: an end is a row of its own.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def started(self, scan: UUID, server: str, *, actor: int | None) -> None:
        self._add(scan, server, "started", "", actor)

    def finished(self, scan: UUID, server: str, verdict: Status, *, actor: int | None) -> None:
        self._add(scan, server, "finished", verdict.value, actor)

    def failed(self, scan: UUID, server: str, failure: str, *, actor: int | None) -> None:
        """Record a failed scan. `failure` is the error's type: its message may hold a secret."""
        self._add(scan, server, "failed", failure, actor)

    def latest(self, server: str) -> ServerScan | None:
        """The latest scan started of a server as it is registered now, or None."""
        with self.database.transaction() as connection:
            started = connection.execute(
                "SELECT e.scan, e.server, u.login, e.at FROM server_scan_events e"
                " JOIN servers s ON s.name = e.server AND e.at >= s.registered_at"
                " LEFT JOIN users u ON u.id = e.actor_id"
                " WHERE e.server = %s AND e.event = 'started' ORDER BY e.id DESC LIMIT 1",
                (server,),
            ).fetchone()
            if started is None:
                return None
            ended = connection.execute(
                "SELECT at, event, detail FROM server_scan_events"
                " WHERE server = %s AND scan = %s AND event <> 'started' AND at >= %s"
                " ORDER BY id LIMIT 1",
                (server, started[0], started[3]),
            ).fetchone()
        if ended is None:
            return ServerScan(*started)
        at, event, detail = ended
        if event == "failed":
            return ServerScan(*started, at, failure=detail)
        return ServerScan(*started, at, verdict=detail)

    def _add(self, scan: UUID, server: str, event: str, detail: str, actor: int | None) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO server_scan_events (scan, server, event, detail, actor_id)"
                " VALUES (%s, %s, %s, %s, %s)",
                (scan, server, event, detail, actor),
            )
