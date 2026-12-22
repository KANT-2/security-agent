"""Turn down proposals that ask for the contents of a file (CHK-06).

Settings are read by probes of their programs since 0030 (2026-12-21), and no entry names a parser
any more. A proposal that does could never be read, so it is rejected, and its name stays taken.
An accepted one cannot be changed: the catalog leaves it out, so it is never read, and a check
that uses it is unknown, as it was. The column stays, so what such an entry asked for is kept.

Revision ID: 0031
Revises: 0030
"""

from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE facts SET state = 'rejected', decided_at = now()"
        " WHERE state = 'proposed' AND parser <> ''"
    )
    op.execute("ALTER TABLE facts ALTER COLUMN parser SET DEFAULT ''")


def downgrade() -> None:
    # A decision is not taken back, as in 0017.
    op.execute("ALTER TABLE facts ALTER COLUMN parser DROP DEFAULT")
