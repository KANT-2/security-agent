import asyncio
import logging
import threading
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from types import TracebackType
from typing import Self

import psycopg
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from psycopg.errors import UndefinedColumn, UndefinedTable
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool, ConnectionPool, PoolTimeout

from agent.storage.database_error import DatabaseError
from agent.storage.postgres_checkpointer import PostgresCheckpointer

# psycopg and its pools warn with the server, user and database in the text ("error connecting
# in 'pool-1': connection to server at ..."), and they keep reconnecting while the web server
# runs. Their warnings stay out of the log; a failure reaches the caller as DatabaseError.
logging.getLogger("psycopg").setLevel(logging.ERROR)

NOT_UPGRADED = "The database lacks tables this version needs: run vuln-agent db upgrade"


class Database:
    """The agent's Postgres database, shared by the stores, the CLI and the web server.

    It connects as the app role. On logs, that role may only read and add rows: changing or
    deleting them is refused by the database itself, not only by the code. Every session uses
    UTC, so timestamps read back the same whoever wrote them. It connects on first use, so a
    command that never touches the database does not need it to be up.
    """

    def __init__(self, url: str, *, max_size: int = 10, timeout: float = 10.0) -> None:
        self._timeout = timeout
        self._opened = False
        self._lock = threading.Lock()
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
        with self._lock:
            if self._opened:
                return
            try:
                self._pool.open(wait=True, timeout=self._timeout)
            except PoolTimeout:
                # The cause names the host and the user, so it is not chained.
                self._pool.close()
                raise DatabaseError("Could not connect to the database") from None
            self._opened = True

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
        self.open()
        try:
            with self._pool.connection() as connection:
                yield connection
        except (UndefinedTable, UndefinedColumn):
            # A new install, or one whose code is newer than its tables.
            raise DatabaseError(NOT_UPGRADED) from None
        except PoolTimeout:
            raise DatabaseError("No database connection became free in time") from None

    @contextmanager
    def try_lock(self, key: int, *, beside: int | None = None) -> Iterator[bool]:
        """Hold the advisory lock `key` for the block, if no other session holds it.

        With `beside`, hold that lock too, shared: any number of sessions may, but nobody can
        take it with `key` meanwhile, and it is not taken while somebody has it so.

        Yields whether it was taken; the block runs either way and should do nothing without it.
        The lock belongs to a connection kept out of the pool for the block, with no transaction
        left open, so a long block holds no rows. If the connection is lost, the database lets
        the lock go.
        """
        self.open()
        try:
            with self._pool.connection() as connection:
                held = []
                for wanted, shared in ((key, ""), (beside, "_shared")):
                    if wanted is None:
                        continue
                    (taken,) = connection.execute(
                        f"SELECT pg_try_advisory_lock{shared}(%s)", (wanted,)
                    ).fetchone()
                    if not taken:
                        break
                    held.append((wanted, shared))
                connection.commit()
                try:
                    yield taken
                finally:
                    if held and not connection.closed:
                        for wanted, shared in held:
                            connection.execute(f"SELECT pg_advisory_unlock{shared}(%s)", (wanted,))
                        connection.commit()
        except PoolTimeout:
            raise DatabaseError("No database connection became free in time") from None

    @asynccontextmanager
    async def checkpointer(self, *, max_size: int = 10) -> AsyncIterator[AsyncPostgresSaver]:
        """The LangGraph checkpointer that keeps the state of conversations here (#46).

        The library needs async connections, so it gets a pool of its own: the same database,
        as the same role. Its tables come from the migrations, and setup() is never called,
        because the app role may not create tables. Errors while it is in use are DatabaseError
        too, and a failed step is kept without its error text (PostgresCheckpointer).

        On Windows the event loop must be a SelectorEventLoop: psycopg cannot run async on the
        default ProactorEventLoop, and would only fail to connect, so that is refused by name.
        """
        if isinstance(asyncio.get_running_loop(), getattr(asyncio, "ProactorEventLoop", ())):
            raise DatabaseError(
                "The stored conversations need a SelectorEventLoop on Windows: psycopg cannot run"
                " async on the ProactorEventLoop"
            )
        pool: AsyncConnectionPool = AsyncConnectionPool(
            self._pool.conninfo,
            min_size=1,
            max_size=max_size,
            timeout=self._timeout,
            check=AsyncConnectionPool.check_connection,
            open=False,
            # What the library asks of its connections.
            kwargs={
                "autocommit": True,
                "prepare_threshold": 0,
                "row_factory": dict_row,
                "options": "-c TimeZone=UTC",
            },
        )
        try:
            await pool.open(wait=True, timeout=self._timeout)
        except PoolTimeout:
            # The cause names the host and the user, so it is not chained.
            await pool.close()
            raise DatabaseError("Could not connect to the database") from None
        except BaseException:
            # Cancelled while connecting, as when the server is stopped: leave no pool behind.
            await pool.close()
            raise
        try:
            yield PostgresCheckpointer(pool)
        finally:
            await pool.close()

    def ensure_partitions(self, months_ahead: int = 2) -> int:
        """Create the monthly partitions of every log up to `months_ahead` months from now.

        Rows can only be added to months that have a partition. `vuln-agent db upgrade` runs this,
        and the timer runs that before each scheduled scan. Returns how many partitions were
        created.
        """
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT agent_ensure_partitions(%s)", (months_ahead,)
            ).fetchone()
        return row[0] if row else 0
