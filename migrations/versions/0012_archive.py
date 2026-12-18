"""Add the archive schema, where partitions past the retention period are kept (#120).

Revision ID: 0012
Revises: 0011
"""

from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The app role gets nothing here: archived records are out of the agent's reach. The owner
    # backs the schema up and may drop what is backed up; nothing in the agent deletes them.
    op.execute("CREATE SCHEMA archive")
    op.execute("REVOKE ALL ON SCHEMA archive FROM PUBLIC")


def downgrade() -> None:
    # Refused while it holds archived partitions: a downgrade does not delete records.
    op.execute("DROP SCHEMA archive")
