"""Look temporary tables up last in the function that makes partitions (SEC-06).

Revision ID: 0022
Revises: 0021
"""

from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # agent_ensure_partitions runs with the owner's rights and reads partitioned_tables by its bare
    # name. Postgres looks in a session's temporary tables first unless pg_temp is named, so a
    # table of the caller's could have stood in for it. With pg_temp last, the real one is found.
    op.execute(
        "ALTER FUNCTION agent_ensure_partitions(integer)"
        " SET search_path = pg_catalog, public, pg_temp"
    )


def downgrade() -> None:
    op.execute(
        "ALTER FUNCTION agent_ensure_partitions(integer) SET search_path = pg_catalog, public"
    )
