"""Add the vulnerabilities a version of a check is about (CHK-03).

Revision ID: 0026
Revises: 0025
"""

from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Set with the version and never changed, like its source: the app may only add rows. The
    # versions saved before name none, so they run where they are active, as they did.
    op.execute("ALTER TABLE checks ADD COLUMN advisories text[] NOT NULL DEFAULT '{}'")


def downgrade() -> None:
    op.execute("ALTER TABLE checks DROP COLUMN advisories")
