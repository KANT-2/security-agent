"""Keep each user's choice of receiving scheduled scan results in their main conversation.

Revision ID: 0019
Revises: 0018
"""

from alembic import context, op

from agent.storage import grant_log

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Only added: the latest choice of a user is the one in force, and the history tells who
    # stopped receiving results when (WEB-02). With nobody receiving them and no channel, the
    # scheduled scan does not run (OPS-01). The user chooses on the settings page, never through
    # the model (AGT-04).
    op.execute("""
        CREATE TABLE result_deliveries (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            user_id bigint NOT NULL REFERENCES users (id),
            receive boolean NOT NULL,
            chosen_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute("CREATE INDEX result_deliveries_user ON result_deliveries (user_id, id)")
    op.execute(grant_log("result_deliveries", app))


def downgrade() -> None:
    op.execute("DROP TABLE result_deliveries")
