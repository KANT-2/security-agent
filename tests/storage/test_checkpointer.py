import asyncio
import secrets

import psycopg
import pytest
from langgraph.checkpoint.base import empty_checkpoint
from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.checkpoint.serde.types import ERROR
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from agent.storage import Database, DatabaseError

CONFIG = {"configurable": {"thread_id": "t1", "checkpoint_ns": ""}}


def run(coroutine):
    """psycopg cannot run async on Windows' default event loop, so tests pick the selector one."""
    with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
        return runner.run(coroutine)


def schema(url):
    """The checkpoint tables as the database describes them."""
    with psycopg.connect(url) as connection:
        columns = connection.execute(
            "SELECT table_name, ordinal_position, column_name, data_type, is_nullable,"
            " column_default FROM information_schema.columns"
            " WHERE table_schema = 'public' AND table_name LIKE 'checkpoint%'"
            " ORDER BY table_name, ordinal_position"
        ).fetchall()
        indexes = connection.execute(
            "SELECT indexname, indexdef FROM pg_indexes"
            " WHERE schemaname = 'public' AND tablename LIKE 'checkpoint%' ORDER BY indexname"
        ).fetchall()
        versions = connection.execute("SELECT v FROM checkpoint_migrations ORDER BY v").fetchall()
    return columns, indexes, versions


@pytest.fixture
def library_schema(postgres_admin):
    """The tables in a database of their own, made by the library's setup()."""
    name = f"test_library_{secrets.token_hex(4)}"
    with psycopg.connect(postgres_admin, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        url = make_conninfo(postgres_admin, dbname=name)
        with psycopg.connect(url, autocommit=True, prepare_threshold=0, row_factory=dict_row) as c:
            PostgresSaver(c).setup()
        yield schema(url)
    finally:
        with psycopg.connect(postgres_admin, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def test_tables_are_those_the_library_makes(postgres, library_schema):
    """#46: the migration matches the library, so its setup() would find nothing left to do.

    This fails when a new library version adds a migration: add one under migrations/ then.
    """
    assert schema(postgres.owner_url) == library_schema


def test_app_role_keeps_reads_and_deletes_conversations(database):
    """#46: the user may delete a conversation, unlike the rows of a log."""

    async def scenario():
        async with database.checkpointer() as saver:
            saved = await saver.aput(CONFIG, empty_checkpoint(), {}, {})
            # Saving the same step again updates it.
            saved = await saver.aput(CONFIG, empty_checkpoint() | {"id": saved_id(saved)}, {}, {})
            await saver.aput_writes(saved, [("messages", "Hello")], "task")
            found = await saver.aget_tuple(CONFIG)
            await saver.adelete_thread("t1")
            return found, await saver.aget_tuple(CONFIG)

    found, after_delete = run(scenario())
    assert found is not None and found.pending_writes == [("task", "messages", "Hello")]
    assert after_delete is None


def saved_id(config):
    return config["configurable"]["checkpoint_id"]


def test_failed_connection_hides_the_connection_string():
    password = secrets.token_urlsafe(12)
    database = Database(f"postgresql://agent:{password}@127.0.0.1:1/agent", timeout=1)

    async def scenario():
        async with database.checkpointer():
            pass

    with pytest.raises(DatabaseError) as raised:
        run(scenario())
    assert raised.value.__cause__ is None
    assert password not in repr(raised.value)


STEP = {"configurable": {**CONFIG["configurable"], "checkpoint_id": "1"}}


async def _list(saver):
    return [saved async for saved in saver.alist(None)]


@pytest.mark.parametrize(
    "use",
    [
        lambda saver: saver.aget_tuple(CONFIG),
        _list,
        lambda saver: saver.aput(CONFIG, empty_checkpoint(), {}, {}),
        lambda saver: saver.aput_writes(STEP, [("messages", "Hello")], "task"),
        lambda saver: saver.adelete_thread("t1"),
    ],
    ids=["get", "list", "put", "put_writes", "delete"],
)
def test_error_while_in_use_hides_the_database_reply(database, use):
    """AGENTS.md: psycopg's message can name the host and the user, so it is not chained."""

    async def scenario():
        async with database.checkpointer() as saver:
            # As when the database goes away while the web server runs.
            await saver.conn.close()
            await use(saver)

    with pytest.raises(DatabaseError) as raised:
        run(scenario())
    assert raised.value.__cause__ is None
    assert raised.value.__suppress_context__


def test_step_error_is_kept_as_its_type_only(database):
    """#46, SEC-04: LangGraph keeps a failed step's error. Its text may hold an address."""

    async def scenario():
        async with database.checkpointer() as saver:
            saved = await saver.aput(CONFIG, empty_checkpoint(), {}, {})
            error = ConnectionError("Could not reach 10.0.0.1 as scan")
            await saver.aput_writes(saved, [(ERROR, error), ("messages", "Hello")], "task")
            return (await saver.aget_tuple(CONFIG)).pending_writes

    assert sorted(run(scenario())) == [
        ("task", ERROR, "ConnectionError"),
        ("task", "messages", "Hello"),
    ]


def test_pool_is_closed_when_opening_is_cancelled(monkeypatch):
    """As when the web server is stopped while it connects: no pool is left running."""
    closed = []

    async def cancelled(pool, wait=False, timeout=30.0):
        raise asyncio.CancelledError

    async def close(pool, timeout=5.0):
        closed.append(pool)

    monkeypatch.setattr(AsyncConnectionPool, "open", cancelled)
    monkeypatch.setattr(AsyncConnectionPool, "close", close)
    database = Database("host=127.0.0.1 port=1 dbname=agent", timeout=1)

    async def scenario():
        async with database.checkpointer():
            pass

    with pytest.raises(asyncio.CancelledError):
        run(scenario())
    assert len(closed) == 1


class StandInProactor(asyncio.SelectorEventLoop):
    """Stands for Windows' ProactorEventLoop, so the test runs on every system."""


def test_windows_default_loop_is_named_not_reported_as_a_failed_connection(monkeypatch):
    """psycopg cannot run async on it, and would only time out connecting."""
    monkeypatch.setattr(asyncio, "ProactorEventLoop", StandInProactor, raising=False)
    database = Database("host=127.0.0.1 port=1 dbname=agent", timeout=1)

    async def scenario():
        async with database.checkpointer():
            pass

    with (
        asyncio.Runner(loop_factory=StandInProactor) as runner,
        pytest.raises(DatabaseError, match="SelectorEventLoop"),
    ):
        runner.run(scenario())
