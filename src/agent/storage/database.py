from collections.abc import Iterator
from contextlib import contextmanager
from types import TracebackType
from typing import Self

import psycopg
from psycopg_pool import ConnectionPool, PoolTimeout

from agent.storage.database_error import DatabaseError


class Database:
    """The agent's Postgres database, shared by the stores, the CLI and the web server.

    It connects as the app role. On logs, that role may only read and add rows: changing or
    deleting them is refused by the database itself, not only by the code. Every session uses
    UTC, so timestamps read back the same whoever wrote them.
    """

    def __init__(self, url: str, *, max_size: int = 10, timeout: float = 10.0) -> None:
        self._timeout = timeout
        self._pool = ConnectionPool(
            url,
            min_size=1,
            max_size=max_size,
            timeout=timeout,
            open=False,
            kwargs={"options": "-c TimeZone=UTC"},
        )

    def open(self) -> None:
        """Connect, or raise DatabaseError without the connection string or the server's reply."""
        try:
            self._pool.open(wait=True, timeout=self._timeout)
        except PoolTimeout:
            # The cause names the host and the user, so it is not chained.
            self._pool.close()
            raise DatabaseError("Could not connect to the database") from None

    def close(self) -> None:
        self._pool.close()

    def __enter__(self) -> Self:
        self.open()
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[psycopg.Connection]:
        """A connection whose work is committed at the end, or rolled back on an exception."""
        try:
            with self._pool.connection() as connection:
                yield connection
        except PoolTimeout:
            raise DatabaseError("No database connection became free in time") from None

    def ensure_partitions(self, months_ahead: int = 2) -> int:
        """Create the monthly partitions of every log up to `months_ahead` months from now.

        Rows can only be added to months that have a partition, so this runs when the agent starts
        and before each scheduled scan. Returns how many partitions were created.
        """
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT agent_ensure_partitions(%s)", (months_ahead,)
            ).fetchone()
        return row[0] if row else 0
