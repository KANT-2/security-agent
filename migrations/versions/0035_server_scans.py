"""Which server an administrator scanned from the page, when, and how it ended (#209).

An end is a row of its own, joined to its start by `scan`. A start without an end is a scan the
web server did not see end, as when it was stopped.

Revision ID: 0035
Revises: 0034
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # `detail` is the verdict on the server once finished, or the type of the error once failed.
    # No address and no error message (SEC-04). actor_id is NULL only in development, where
    # nobody signs in and no administrator exists yet.
    op.execute("""
        CREATE TABLE server_scan_events (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            scan uuid NOT NULL,
            server text NOT NULL,
            event text NOT NULL CHECK (event IN ('started', 'finished', 'failed')),
            detail text NOT NULL DEFAULT '',
            actor_id bigint REFERENCES users (id),
            PRIMARY KEY (id, at)
        ) PARTITION BY RANGE (at)
    """)
    op.execute("CREATE INDEX server_scan_events_server ON server_scan_events (server, id)")
    op.execute(partition_monthly("server_scan_events"))
    op.execute(grant_log("server_scan_events", context.config.attributes["app_role"]))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    op.execute("DELETE FROM partitioned_tables WHERE name = 'server_scan_events'")
    op.execute("DROP TABLE server_scan_events")
