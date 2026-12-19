from datetime import timedelta

from agent.storage import Database


class ScanRunLog:
    """When each scheduled scan began and how it ended (OPS-01).

    Rows are only added, split by month: an end is a row of its own. Times are the database's,
    so every web process reads the same clock.
    """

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
                "SELECT clock_timestamp() - max(at) FROM scheduled_scan_runs"
                " WHERE event = 'started'"
            ).fetchone()
        return row[0] if row else None

    def _add(self, event: str, detail: str = "") -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO scheduled_scan_runs (event, detail) VALUES (%s, %s)", (event, detail)
            )
