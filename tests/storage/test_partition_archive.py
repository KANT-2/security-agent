import secrets
import threading
from datetime import timedelta

import psycopg
import pytest

from agent.storage import (
    ARCHIVE_SCHEMA,
    archive_partitions,
    grant_log,
    partition_monthly,
    retention,
)


def owner_runs(postgres, statement, params=()):
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        return owner.execute(statement, params).fetchall()


@pytest.fixture
def logs(postgres):
    """Two logs partitioned by month, as migrations declare them: each note points to an event.

    A note is split by its own time, which may be in a later month than its event's.
    """
    suffix = secrets.token_hex(4)
    events, notes = f"test_events_{suffix}", f"test_notes_{suffix}"
    create_events = (
        f"CREATE TABLE {events} (id bigint GENERATED ALWAYS AS IDENTITY,"
        f" at timestamptz NOT NULL, PRIMARY KEY (id, at)) PARTITION BY RANGE (at)"
    )
    create_notes = (
        f"CREATE TABLE {notes} (id bigint GENERATED ALWAYS AS IDENTITY,"
        f" at timestamptz NOT NULL, event_id bigint NOT NULL, event_at timestamptz NOT NULL,"
        f" PRIMARY KEY (id, at), FOREIGN KEY (event_id, event_at) REFERENCES {events} (id, at))"
        f" PARTITION BY RANGE (at)"
    )
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        for statement in (
            create_events,
            create_notes,
            partition_monthly(events),
            partition_monthly(notes),
            grant_log(events, postgres.app_role),
            grant_log(notes, postgres.app_role),
        ):
            owner.execute(statement)
    yield events, notes
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        owner.execute(f"DELETE FROM partitioned_tables WHERE name IN ('{events}', '{notes}')")
        owner.execute(f"DROP TABLE {notes}, {events}")


def add_event(database, events, month):
    with database.transaction() as connection:
        (event_id, at) = connection.execute(
            f"INSERT INTO {events} (at) VALUES (%s) RETURNING id, at",
            (month + timedelta(days=10),),
        ).fetchone()
    return event_id, at


def add_note(database, notes, month, event):
    with database.transaction() as connection:
        connection.execute(
            f"INSERT INTO {notes} (at, event_id, event_at) VALUES (%s, %s, %s)",
            (month + timedelta(days=12), *event),
        )


def schema_of(postgres, table, month):
    rows = owner_runs(
        postgres,
        "SELECT schemaname FROM pg_tables WHERE tablename = %s",
        (f"{table}_y{month:%Y}m{month:%m}",),
    )
    return rows[0][0] if rows else None


def count(postgres, schema, table, month):
    return owner_runs(postgres, f"SELECT count(*) FROM {schema}.{table}_y{month:%Y}m{month:%m}")[0][
        0
    ]


def test_months_past_the_retention_move_to_the_archive_with_their_rows(
    database, postgres, logs, old_partitions
):
    """The month twelve months back stays: every row is kept at least twelve months (#120)."""
    events, notes = logs
    old, kept = old_partitions(events, 13), old_partitions(events, 12)
    old_partitions(notes, 13), old_partitions(notes, 12)
    for month in (old, kept):
        add_note(database, notes, month, add_event(database, events, month))

    assert archive_partitions(postgres.owner_url) == 2

    for table in (events, notes):
        assert schema_of(postgres, table, old) == ARCHIVE_SCHEMA
        assert count(postgres, ARCHIVE_SCHEMA, table, old) == 1
        assert schema_of(postgres, table, kept) == "public"
        with database.transaction() as connection:
            assert connection.execute(f"SELECT count(*) FROM {table}").fetchone() == (1,)


def test_archiving_again_moves_nothing(postgres, logs, old_partitions):
    events, _ = logs
    old_partitions(events, 14)
    assert archive_partitions(postgres.owner_url) == 1
    assert archive_partitions(postgres.owner_url) == 0


def test_agent_cannot_read_the_archive(database, postgres, logs, old_partitions):
    events, _ = logs
    old = old_partitions(events, 13)
    add_event(database, events, old)
    archive_partitions(postgres.owner_url)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(f"SELECT * FROM {ARCHIVE_SCHEMA}.{events}_y{old:%Y}m{old:%m}")
    with database.transaction() as connection:
        assert connection.execute(
            "SELECT has_schema_privilege(%s, 'USAGE')", (ARCHIVE_SCHEMA,)
        ).fetchone() == (False,)


def test_archived_partitions_keep_no_foreign_keys(postgres, logs, old_partitions):
    """Else an archived note would hold its event's month in the live table for good."""
    events, notes = logs
    old_partitions(events, 13)
    old = old_partitions(notes, 13)
    archive_partitions(postgres.owner_url)
    keys = owner_runs(
        postgres,
        "SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND conrelid = to_regclass(%s)",
        (f"{ARCHIVE_SCHEMA}.{notes}_y{old:%Y}m{old:%m}",),
    )
    assert keys == [(0,)]


def test_month_pointed_to_by_a_row_that_stays_waits(database, postgres, logs, old_partitions):
    """A note of a kept month may point to an event of an older one: that event stays live."""
    events, notes = logs
    old, kept = old_partitions(events, 13), old_partitions(events, 12)
    old_partitions(notes, 13), old_partitions(notes, 12)
    add_note(database, notes, kept, add_event(database, events, old))

    assert archive_partitions(postgres.owner_url) == 1

    assert schema_of(postgres, notes, old) == ARCHIVE_SCHEMA
    assert schema_of(postgres, events, old) == "public"
    with database.transaction() as connection:
        assert connection.execute(
            f"SELECT count(*) FROM {notes} n JOIN {events} e"
            " ON e.id = n.event_id AND e.at = n.event_at"
        ).fetchone() == (1,)


def test_kept_months_stay_with_the_tables_pointing_to_them(
    database, postgres, logs, old_partitions
):
    events, notes = logs
    old = old_partitions(events, 13)
    old_partitions(notes, 13)
    add_note(database, notes, old, add_event(database, events, old))

    assert archive_partitions(postgres.owner_url, keep={events: [old]}) == 0

    assert schema_of(postgres, events, old) == "public"
    assert schema_of(postgres, notes, old) == "public"


def test_partition_of_a_table_in_use_waits_for_the_next_run(
    database, postgres, logs, old_partitions, monkeypatch
):
    """The timer does not hang behind a long transaction of the web server."""
    monkeypatch.setattr(retention, "LOCK_TIMEOUT", "100ms")
    events, _ = logs
    old = old_partitions(events, 13)
    reading, done = threading.Event(), threading.Event()

    def read() -> None:
        with database.transaction() as connection:
            connection.execute(f"SELECT count(*) FROM {events}").fetchone()
            reading.set()
            done.wait(10)

    reader = threading.Thread(target=read)
    reader.start()
    try:
        assert reading.wait(10)
        assert archive_partitions(postgres.owner_url) == 0
        assert schema_of(postgres, events, old) == "public"
    finally:
        done.set()
        reader.join()
    assert archive_partitions(postgres.owner_url) == 1
