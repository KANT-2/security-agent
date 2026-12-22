import secrets
from datetime import UTC, datetime

import psycopg
import pytest

from agent.storage import Database, DatabaseError, grant_log, grant_state, partition_monthly


def owner_runs(postgres, *statements):
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        for statement in statements:
            owner.execute(statement)


@pytest.fixture
def log_table(postgres):
    """A log partitioned by month, as later migrations declare them."""
    name = f"test_log_{secrets.token_hex(4)}"
    owner_runs(
        postgres,
        f"CREATE TABLE {name} (id bigint GENERATED ALWAYS AS IDENTITY, at timestamptz NOT NULL,"
        f" note text, PRIMARY KEY (id, at)) PARTITION BY RANGE (at)",
        partition_monthly(name),
        grant_log(name, postgres.app_role),
    )
    yield name
    owner_runs(
        postgres, f"DELETE FROM partitioned_tables WHERE name = '{name}'", f"DROP TABLE {name}"
    )


@pytest.fixture
def state_table(postgres):
    name = f"test_state_{secrets.token_hex(4)}"
    owner_runs(
        postgres,
        f"CREATE TABLE {name} (name text PRIMARY KEY, note text)",
        grant_state(name, postgres.app_role),
    )
    yield name
    owner_runs(postgres, f"DROP TABLE {name}")


def partitions(database, table):
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid"
            " WHERE i.inhparent = %s::regclass ORDER BY 1",
            (table,),
        ).fetchall()
    return [row[0] for row in rows]


def month_name(table, year, month):
    return f"{table}_y{year:04d}m{month:02d}"


def test_partitions_cover_last_this_and_the_coming_months(database, log_table):
    assert database.ensure_partitions(months_ahead=2) >= 4
    now = datetime.now(UTC)
    months = [
        ((now.year * 12 + now.month - 1 + delta) // 12, (now.month - 1 + delta) % 12 + 1)
        for delta in (-1, 0, 1, 2)
    ]
    assert partitions(database, log_table) == [month_name(log_table, y, m) for y, m in months]


def test_creating_partitions_again_changes_nothing(database, log_table):
    database.ensure_partitions()
    before = partitions(database, log_table)
    assert database.ensure_partitions() == 0
    assert partitions(database, log_table) == before


def test_rows_go_to_the_partition_of_their_month(database, log_table):
    database.ensure_partitions()
    with database.transaction() as connection:
        connection.execute(f"INSERT INTO {log_table} (at, note) VALUES (now(), 'added')")
        row = connection.execute(f"SELECT tableoid::regclass::text FROM {log_table}").fetchone()
    now = datetime.now(UTC)
    assert row[0] == month_name(log_table, now.year, now.month)


def test_app_role_cannot_change_or_delete_log_rows(database, log_table):
    database.ensure_partitions()
    with database.transaction() as connection:
        connection.execute(f"INSERT INTO {log_table} (at, note) VALUES (now(), 'kept')")
    for statement in (f"UPDATE {log_table} SET note = 'changed'", f"DELETE FROM {log_table}"):
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            database.transaction() as connection,
        ):
            connection.execute(statement)
    with database.transaction() as connection:
        assert connection.execute(f"SELECT note FROM {log_table}").fetchall() == [("kept",)]


def test_app_role_cannot_reach_partitions_directly(database, log_table):
    database.ensure_partitions()
    now = datetime.now(UTC)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(f"DELETE FROM {month_name(log_table, now.year, now.month)}")


def test_app_role_cannot_create_or_drop_tables(database, log_table):
    for statement in ("CREATE TABLE intruder (id int)", f"DROP TABLE {log_table}"):
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            database.transaction() as connection,
        ):
            connection.execute(statement)


def test_app_role_may_change_state_rows(database, state_table):
    with database.transaction() as connection:
        connection.execute(f"INSERT INTO {state_table} VALUES ('a', 'first')")
        connection.execute(f"UPDATE {state_table} SET note = 'second'")
        connection.execute(f"DELETE FROM {state_table}")


def test_months_ahead_is_limited(database):
    with pytest.raises(psycopg.errors.RaiseException, match="between 0 and 12"):
        database.ensure_partitions(months_ahead=120)


def test_work_is_rolled_back_on_an_exception(database, state_table):
    with pytest.raises(RuntimeError), database.transaction() as connection:
        connection.execute(f"INSERT INTO {state_table} VALUES ('a', 'lost')")
        raise RuntimeError
    with database.transaction() as connection:
        assert connection.execute(f"SELECT count(*) FROM {state_table}").fetchone() == (0,)


def test_sessions_use_utc(database):
    with database.transaction() as connection:
        assert connection.execute("SHOW TimeZone").fetchone() == ("UTC",)


def test_failed_connection_hides_the_connection_string():
    password = secrets.token_urlsafe(12)
    url = f"postgresql://agent:{password}@127.0.0.1:1/agent"
    with pytest.raises(DatabaseError) as raised:
        Database(url, timeout=1).open()
    assert str(raised.value) == "Could not connect to the database"
    assert raised.value.__cause__ is None
    assert raised.value.__suppress_context__
    assert password not in repr(raised.value)


def test_failed_connection_leaves_no_connection_details_in_the_log(caplog):
    """The pool's own warnings name the server and the user, so they are not logged."""
    with pytest.raises(DatabaseError):
        Database("postgresql://agent_login@127.0.0.1:1/agent", timeout=1).open()
    assert "127.0.0.1" not in caplog.text
    assert "agent_login" not in caplog.text


@pytest.mark.parametrize("query", ["SELECT 1 FROM not_made", "SELECT not_made FROM users"])
def test_tables_not_made_yet_say_what_to_run(database, query):
    """A new install, or new code before its migration."""
    expected = pytest.raises(DatabaseError, match="run vuln-agent db upgrade")
    with expected as raised, database.transaction() as connection:
        connection.execute(query)
    assert raised.value.__suppress_context__
