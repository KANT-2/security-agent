"""Keep when the results of each server were last saved.

Revision ID: 0025
Revises: 0024
"""

from alembic import context, op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # A server without findings has no row anywhere else, so it could not be told from one that
    # was never judged (CHK-04). One row a server, brought up to date by each scan that saves its
    # results, as last_seen is in findings.
    op.execute("""
        CREATE TABLE judged_servers (
            server text PRIMARY KEY,
            last_judged timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute(f"GRANT SELECT, INSERT, UPDATE (last_judged) ON judged_servers TO {app}")
    # What earlier scans left. A server they found nothing on is told as not judged until the next
    # scan saves its results.
    op.execute("""
        INSERT INTO judged_servers (server, last_judged)
        SELECT server, max(last_seen) FROM (
            SELECT server, last_seen FROM findings
            UNION ALL SELECT server, last_seen FROM check_results
            UNION ALL SELECT server, last_seen FROM unknown_results
        ) AS saved GROUP BY server
    """)


def downgrade() -> None:
    op.execute("DROP TABLE judged_servers")
