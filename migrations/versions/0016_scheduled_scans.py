"""Keep what tells whether a snapshot can still be trusted, the runs of the scheduled scan, and
what could not be checked.

Revision ID: 0016
Revises: 0015
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # The server's clock, boot ID and latest package database change when collecting began
    # (CHK-06). A later scheduled scan compares them with the server's again, and looks for
    # logins since server_time. All are NULL in snapshots taken before, and in snapshots whose
    # state could not be read: those are never trusted, so the server is collected again.
    op.execute("""
        ALTER TABLE snapshots
            ADD COLUMN server_time timestamptz,
            ADD COLUMN boot_id text CHECK (boot_id ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'),
            ADD COLUMN packages_changed_at timestamptz
    """)
    # When each scheduled scan began and how it ended (OPS-01). Only added: an end is a row of
    # its own. The latest start tells every web process when the next scan is due.
    op.execute("""
        CREATE TABLE scheduled_scan_runs (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            event text NOT NULL CHECK (event IN ('started', 'finished', 'failed')),
            detail text NOT NULL DEFAULT '',
            PRIMARY KEY (id, at)
        ) PARTITION BY RANGE (at)
    """)
    op.execute("CREATE INDEX scheduled_scan_runs_event ON scheduled_scan_runs (event, at)")
    op.execute(partition_monthly("scheduled_scan_runs"))
    op.execute(grant_log("scheduled_scan_runs", app))
    op.execute("SELECT agent_ensure_partitions()")
    # What each server could not have checked, so an alert tells it once and not at every scan
    # (VUL-06, 2026-12-19). Like findings: an unknown is the same while its subject and reason
    # are, and one that goes away is resolved, not deleted. `server` is a registered name and
    # `subject` never an address (SEC-04).
    op.execute("""
        CREATE TABLE unknown_results (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            server text NOT NULL,
            subject text NOT NULL,
            reason text NOT NULL,
            detail text NOT NULL,
            collected_at timestamptz,
            first_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
            last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
            resolved_at timestamptz
        )
    """)
    op.execute("""
        CREATE UNIQUE INDEX unknown_results_open ON unknown_results (server, subject, reason)
            WHERE resolved_at IS NULL
    """)
    # The app changes only what a later scan updates, as for findings.
    op.execute(f"GRANT SELECT, INSERT ON unknown_results TO {app}")
    op.execute(
        f"GRANT UPDATE (detail, collected_at, last_seen, resolved_at) ON unknown_results TO {app}"
    )


def downgrade() -> None:
    op.execute("DROP TABLE unknown_results")
    op.execute("DELETE FROM partitioned_tables WHERE name = 'scheduled_scan_runs'")
    op.execute("DROP TABLE scheduled_scan_runs")
    op.execute("""
        ALTER TABLE snapshots
            DROP COLUMN server_time,
            DROP COLUMN boot_id,
            DROP COLUMN packages_changed_at
    """)
