"""Give each user a main conversation, where scheduled jobs post their results (WEB-02).

Revision ID: 0018
Revises: 0017
"""

from alembic import context, op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Like the dot of a chat app, a user has one main conversation with the agent. Results are
    # kept as its messages with the role 'result'. `delivered_result_id` is the latest of them
    # given to the model, with the user's next message after them; it only grows.
    op.execute("""
        ALTER TABLE conversations
            ADD COLUMN main boolean NOT NULL DEFAULT false,
            ADD COLUMN delivered_result_id bigint
    """)
    op.execute("CREATE UNIQUE INDEX conversations_main ON conversations (user_id) WHERE main")
    op.execute(f"GRANT UPDATE (delivered_result_id) ON conversations TO {app}")


def downgrade() -> None:
    app = context.config.attributes["app_role"]
    op.execute(f"REVOKE UPDATE (delivered_result_id) ON conversations FROM {app}")
    op.execute("DROP INDEX conversations_main")
    op.execute("ALTER TABLE conversations DROP COLUMN main, DROP COLUMN delivered_result_id")
