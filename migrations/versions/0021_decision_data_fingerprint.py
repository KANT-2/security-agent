"""Keep the vulnerability data an administrator's answer was decided on (classification API).

Revision ID: 0021
Revises: 0020
"""

from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The SHA-256 of the record's data the model would be sent, when the answer was set: the
    # result message tells when it has changed since (2026-12-20). Empty when the record was
    # not found then, and for the answers set before. The table stays only added (grant_log).
    op.execute(
        "ALTER TABLE classification_decisions ADD COLUMN data_fingerprint text"
        " CHECK (data_fingerprint ~ '^[0-9a-f]{64}$')"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE classification_decisions DROP COLUMN data_fingerprint")
