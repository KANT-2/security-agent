"""Keep the kernels installed on a server, to tell when it needs a reboot (#59).

Revision ID: 0011
Revises: 0010
"""

from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The releases, as uname -r gives them, of the installed kernels. NULL: they were not read.
    # Only the running kernel is matched against advisories (VUL-02); these only tell whether a
    # newer one waits for a reboot.
    op.execute("ALTER TABLE snapshots ADD COLUMN installed_kernels text[]")


def downgrade() -> None:
    op.execute("ALTER TABLE snapshots DROP COLUMN installed_kernels")
