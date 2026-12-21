"""Keep the packages of other repositories than the distribution's in snapshots (#108).

Revision ID: 0024
Revises: 0023
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Their names and versions, so they can be matched against NVD (#108). Snapshots taken before
    # have none: they keep only the names, among the not covered unknowns, and are matched as
    # they were. Rows are history like the other children of snapshots.
    op.execute("""
        CREATE TABLE snapshot_outside_packages (
            snapshot_id bigint NOT NULL,
            collected_at timestamptz NOT NULL,
            seq integer NOT NULL,
            manager text NOT NULL,
            name text NOT NULL,
            version text NOT NULL,
            origin text NOT NULL,
            PRIMARY KEY (snapshot_id, collected_at, seq),
            FOREIGN KEY (snapshot_id, collected_at) REFERENCES snapshots (id, collected_at)
        ) PARTITION BY RANGE (collected_at)
    """)
    op.execute(partition_monthly("snapshot_outside_packages"))
    op.execute(grant_log("snapshot_outside_packages", app))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    op.execute("DELETE FROM partitioned_tables WHERE name = 'snapshot_outside_packages'")
    op.execute("DROP TABLE snapshot_outside_packages")
