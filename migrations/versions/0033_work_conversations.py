"""Conversations that propose commands for one server (REM-01).

The server is given when the conversation is made, and the app role may not change it: only the
columns granted in 0006 and 0018 can be. So a conversation never turns into one that proposes
commands, or into one for another server.

Revision ID: 0033
Revises: 0032
"""

from alembic import op

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE conversations ADD COLUMN work_server text")


def downgrade() -> None:
    op.execute("ALTER TABLE conversations DROP COLUMN work_server")
