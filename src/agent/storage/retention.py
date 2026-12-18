"""How long the monthly partitions stay in the live tables (#120).

Partitions older than MONTHS_KEPT months are detached and moved to the archive schema, which the
app role cannot reach. Nothing is deleted: the owner backs the schema up and may drop what is
backed up.
"""

import re
from collections.abc import Iterable, Mapping
from datetime import date

import psycopg
from psycopg import sql

from agent.storage.database import Database

MONTHS_KEPT = 12
ARCHIVE_SCHEMA = "archive"
# How long a move waits for a table in use; a partition that waits longer moves on the next run.
LOCK_TIMEOUT = "10s"

# The foreign keys between partitioned tables, by the referencing and the referenced table.
_REFERENCES = """
    SELECT r.relname, t.relname
    FROM pg_constraint f
    JOIN pg_class r ON r.oid = f.conrelid
    JOIN pg_class t ON t.oid = f.confrelid
    WHERE f.contype = 'f' AND f.conparentid = 0 AND r.relkind = 'p' AND t.relkind = 'p'
      AND r.relname IN (SELECT name FROM partitioned_tables)
      AND t.relname IN (SELECT name FROM partitioned_tables)
"""

# The partitions of every table partitioned by month. Those of tables that others point to come
# last, so the rows pointing to them have moved first.
_PARTITIONS = """
    SELECT p.name, c.relname, c.oid
    FROM partitioned_tables p
    JOIN pg_inherits i ON i.inhparent = to_regclass(format('public.%I', p.name))
    JOIN pg_class c ON c.oid = i.inhrelid
    ORDER BY EXISTS (
        SELECT FROM pg_constraint f
        WHERE f.contype = 'f' AND f.conparentid = 0 AND f.confrelid = i.inhparent
    ), p.name, c.relname
"""


def archive_partitions(owner_url: str, keep: Mapping[str, Iterable[date]] | None = None) -> int:
    """Move the monthly partitions older than MONTHS_KEPT months to the archive schema.

    The month MONTHS_KEPT months back and those after it stay, so every row is kept at least
    MONTHS_KEPT months. `keep` names further months to leave, by table and first day, such as
    the months holding a registered server's latest snapshot. Tables whose rows point to a table
    keep the same months as it, since they are split by the time of the row they point to.

    It connects as the role that owns the tables. Each partition moves in a transaction of its
    own, without its foreign keys. One still pointed to by a row that stays, or whose table stays
    locked, is left for the next run. Returns how many partitions moved.
    """
    with Database(owner_url, max_size=1) as owner:
        with owner.transaction() as connection:
            (first_kept,) = connection.execute(
                "SELECT (date_trunc('month', now()) - make_interval(months => %s))::date",
                (MONTHS_KEPT,),
            ).fetchone()
            references = connection.execute(_REFERENCES).fetchall()
        kept = _kept_months(keep or {}, references)
        moved = 0
        while True:
            # A move can free a partition that an earlier one in the pass was waiting for.
            with owner.transaction() as connection:
                partitions = connection.execute(_PARTITIONS).fetchall()
            progress = False
            for parent, partition, oid in partitions:
                month = _month(parent, partition)
                if month is None or month >= first_kept or month in kept.get(parent, ()):
                    continue
                if _move(owner, parent, partition, oid):
                    moved += 1
                    progress = True
            if not progress:
                return moved


def _kept_months(
    keep: Mapping[str, Iterable[date]], references: list[tuple[str, str]]
) -> dict[str, set[date]]:
    kept = {table: set(months) for table, months in keep.items()}
    spread = True
    while spread:
        spread = False
        for referencing, referenced in references:
            missing = kept.get(referenced, set()) - kept.get(referencing, set())
            if missing:
                kept.setdefault(referencing, set()).update(missing)
                spread = True
    return kept


def _month(parent: str, partition: str) -> date | None:
    """The month of a partition named as agent_ensure_partitions names them, else None."""
    match = re.fullmatch(rf"{re.escape(parent)}_y(\d{{4}})m(\d{{2}})", partition)
    return date(int(match[1]), int(match[2]), 1) if match else None


def _move(owner: Database, parent: str, partition: str, oid: int) -> bool:
    table = sql.Identifier("public", partition)
    try:
        with owner.transaction() as connection:
            connection.execute("SELECT set_config('lock_timeout', %s, true)", (LOCK_TIMEOUT,))
            connection.execute(
                sql.SQL("ALTER TABLE {} DETACH PARTITION {}").format(
                    sql.Identifier("public", parent), table
                )
            )
            # An archived partition stands alone: its foreign keys would hold back the
            # partitions it points to.
            keys = connection.execute(
                "SELECT conname FROM pg_constraint"
                " WHERE contype = 'f' AND conparentid = 0 AND conrelid = %s",
                (oid,),
            ).fetchall()
            for (key,) in keys:
                connection.execute(
                    sql.SQL("ALTER TABLE {} DROP CONSTRAINT {}").format(table, sql.Identifier(key))
                )
            connection.execute(
                sql.SQL("ALTER TABLE {} SET SCHEMA {}").format(
                    table, sql.Identifier(ARCHIVE_SCHEMA)
                )
            )
    except (psycopg.errors.ForeignKeyViolation, psycopg.errors.LockNotAvailable):
        return False
    return True
