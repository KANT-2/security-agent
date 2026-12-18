"""Add the record of the events that bring new vulnerabilities to classify (#63).

Revision ID: 0013
Revises: 0012
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

EVENT_TABLES = ("advisory_events", "advisory_event_findings")


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # One row per event, only added (AGENTS.md). The kind is checked in code with
    # AdvisoryEventKind, as model_calls.task is since 0009, so a new kind needs no migration.
    op.execute("""
        CREATE TABLE advisory_events (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            kind text NOT NULL,
            PRIMARY KEY (id, at)
        ) PARTITION BY RANGE (at)
    """)
    # Where each vulnerability of an event was found: one row per finding, copied as it was, not
    # pointed to in findings, where a later scan changes the version in place (#58). `at` is the
    # event's, so each row lands in its event's month. `server` is a registered name, not a
    # reference: the record outlives a server that is no longer registered, as results do. There
    # is no address column (SEC-04). `collected_at` finds the snapshot again with the server's
    # name.
    op.execute("""
        CREATE TABLE advisory_event_findings (
            event_id bigint NOT NULL,
            at timestamptz NOT NULL,
            seq integer NOT NULL,
            advisory_id text NOT NULL,
            category text NOT NULL CHECK (category IN ('new', 'kev', 'malicious')),
            server text NOT NULL,
            ecosystem text NOT NULL,
            package text NOT NULL,
            version text NOT NULL,
            location text,
            collected_at timestamptz,
            PRIMARY KEY (event_id, at, seq),
            FOREIGN KEY (event_id, at) REFERENCES advisory_events (id, at)
        ) PARTITION BY RANGE (at)
    """)
    op.execute(
        "CREATE INDEX advisory_event_findings_advisory ON advisory_event_findings (advisory_id, at)"
    )
    for table in EVENT_TABLES:
        op.execute(partition_monthly(table))
        op.execute(grant_log(table, app))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    names = ", ".join(f"'{table}'" for table in EVENT_TABLES)
    op.execute(f"DELETE FROM partitioned_tables WHERE name IN ({names})")
    for table in reversed(EVENT_TABLES):
        op.execute(f"DROP TABLE {table}")
