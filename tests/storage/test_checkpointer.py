import asyncio
import secrets

import psycopg
import pytest
from langgraph.checkpoint.base import empty_checkpoint
from langgraph.checkpoint.postgres import PostgresSaver
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row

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
