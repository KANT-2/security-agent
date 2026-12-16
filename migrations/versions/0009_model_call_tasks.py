"""Check the task of a model call in code, not in the table (#87 review).

Revision ID: 0009
Revises: 0008
"""

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ModelCallLog checks the task with ModelTask, so a new task needs no migration.
    op.execute("ALTER TABLE model_calls DROP CONSTRAINT model_calls_task_check")


def downgrade() -> None:
    op.execute("""
        ALTER TABLE model_calls ADD CONSTRAINT model_calls_task_check
            CHECK (task IN ('chat', 'classify', 'write_check', 'explain', 'summarize'))
    """)
