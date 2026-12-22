"""What each scheduled scan did with each server, and why it collected one again (#209).

Revision ID: 0036
Revises: 0035
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Kinds only: no user, address or line of a log (CHK-06). `reason` is why a snapshot was no
    # longer trusted, and NULL for a server collected for the first time.
    op.execute("""
        CREATE TABLE server_looks (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            server text NOT NULL,
            action text NOT NULL CHECK (action IN ('kept', 'collected', 'judged')),
            reason text CHECK (reason IS NULL OR action = 'collected'),
            PRIMARY KEY (id, at)
        ) PARTITION BY RANGE (at)
    """)
    op.execute("CREATE INDEX server_looks_server ON server_looks (server, at)")
    op.execute(partition_monthly("server_looks"))
    op.execute(grant_log("server_looks", context.config.attributes["app_role"]))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    op.execute("DELETE FROM partitioned_tables WHERE name = 'server_looks'")
    op.execute("DROP TABLE server_looks")
