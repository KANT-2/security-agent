"""Who opened a shell on a server from the page, and when it ended (REM-02).

What was typed and printed is not kept. An open without a close is a shell whose end the web
server did not see.

Revision ID: 0034
Revises: 0033
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE work_terminal_events (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            terminal uuid NOT NULL,
            server text NOT NULL,
            account text NOT NULL,
            action text NOT NULL CHECK (action IN ('open', 'close')),
            reason text,
            actor_id bigint NOT NULL REFERENCES users (id),
            PRIMARY KEY (id, at)
        ) PARTITION BY RANGE (at)
    """)
    op.execute(partition_monthly("work_terminal_events"))
    op.execute(grant_log("work_terminal_events", context.config.attributes["app_role"]))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    op.execute("DELETE FROM partitioned_tables WHERE name = 'work_terminal_events'")
    op.execute("DROP TABLE work_terminal_events")
