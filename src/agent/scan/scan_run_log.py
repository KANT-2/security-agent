from datetime import timedelta

from agent.scan.scan_run import ScanRun
from agent.storage import Database


class ScanRunLog:
    """When each run of a job began and how it ended: the scheduled scan (OPS-01), or the
    classification of new vulnerabilities (AGT-05), each in a table of its own.

    Rows are only added, split by month: an end is a row of its own. Times are the database's,
    so every web process reads the same clock.
    """

    table = "scheduled_scan_runs"

    def __init__(self, database: Database) -> None:
        self.database = database

    def started(self) -> None:
        self._add("started")

    def finished(self) -> None:
        self._add("finished")

    def failed(self, detail: str) -> None:
        """Record a failed run. `detail` is the error's type: its message may hold a secret."""
        self._add("failed", detail)

    def since_last_start(self) -> timedelta | None:
        """How long ago the latest scan began, or None if none ever did."""
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT clock_timestamp() - max(at) FROM {self.table} WHERE event = 'started'"
            ).fetchone()
        return row[0] if row else None

    def latest(self) -> ScanRun | None:
        """The latest scan, ended or still running, or None if none ever began."""
        with self.database.transaction() as connection:
            started = connection.execute(
                f"SELECT max(at) FROM {self.table} WHERE event = 'started'"
            ).fetchone()[0]
            if started is None:
                return None
            ended = connection.execute(
                f"SELECT at, event, detail FROM {self.table}"
                " WHERE event <> 'started' AND at >= %s ORDER BY at, id LIMIT 1",
                (started,),
            ).fetchone()
        if ended is None:
            return ScanRun(started)
        at, event, detail = ended
        return ScanRun(started, at, detail if event == "failed" else "")

    def _add(self, event: str, detail: str = "") -> None:
        with self.database.transaction() as connection:
            connection.execute(
                f"INSERT INTO {self.table} (event, detail) VALUES (%s, %s)", (event, detail)
            )
