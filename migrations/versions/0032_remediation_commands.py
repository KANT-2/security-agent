"""Work accounts, and the commands administrators approve to run with them (REM-01).

A command, its decision and its end are three logs. The decision is keyed by the command, so a
command is decided once: approving it is what starts it, and it can never start again. All three
are split by the time the command was proposed, which makes that key hold across partitions.

Revision ID: 0032
Revises: 0031
"""

from alembic import context, op

from agent.storage import grant_log, grant_state, partition_monthly

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Removing a server removes its work account too. The key itself stays in its file.
    op.execute("""
        CREATE TABLE work_accounts (
            server text PRIMARY KEY REFERENCES servers (name) ON DELETE CASCADE,
            account text NOT NULL,
            key_path text NOT NULL,
            registered_at timestamptz NOT NULL DEFAULT now(),
            registered_by bigint NOT NULL REFERENCES users (id)
        )
    """)
    op.execute(grant_state("work_accounts", app))
    op.execute("""
        CREATE TABLE work_account_events (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            server text NOT NULL,
            account text NOT NULL,
            action text NOT NULL CHECK (action IN ('register', 'remove')),
            actor_id bigint REFERENCES users (id),
            at timestamptz NOT NULL DEFAULT now()
        )
    """)
    op.execute(grant_log("work_account_events", app))

    op.execute("""
        CREATE TABLE work_commands (
            id bigint GENERATED ALWAYS AS IDENTITY,
            proposed_at timestamptz NOT NULL DEFAULT now(),
            server text NOT NULL,
            account text NOT NULL,
            command text NOT NULL,
            reason text NOT NULL,
            thread_id text,
            tool_call_id text,
            PRIMARY KEY (id, proposed_at)
        ) PARTITION BY RANGE (proposed_at)
    """)
    op.execute("CREATE INDEX work_commands_server ON work_commands (server, id)")
    op.execute("""
        CREATE TABLE work_command_decisions (
            command_id bigint NOT NULL,
            proposed_at timestamptz NOT NULL,
            decision text NOT NULL CHECK (decision IN ('run', 'deny')),
            decided_by bigint NOT NULL REFERENCES users (id),
            decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (command_id, proposed_at)
        ) PARTITION BY RANGE (proposed_at)
    """)
    # No exit code: the connection was lost, and whether the command finished is not known.
    op.execute("""
        CREATE TABLE work_command_ends (
            command_id bigint NOT NULL,
            proposed_at timestamptz NOT NULL,
            exit_code integer,
            ended_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (command_id, proposed_at)
        ) PARTITION BY RANGE (proposed_at)
    """)
    for table in ("work_commands", "work_command_decisions", "work_command_ends"):
        op.execute(partition_monthly(table))
        op.execute(grant_log(table, app))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    op.execute("""
        DELETE FROM partitioned_tables
        WHERE name IN ('work_commands', 'work_command_decisions', 'work_command_ends')
    """)
    for table in (
        "work_command_ends",
        "work_command_decisions",
        "work_commands",
        "work_account_events",
        "work_accounts",
    ):
        op.execute(f"DROP TABLE {table}")
