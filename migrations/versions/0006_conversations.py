"""Add the conversations and the record of what the agent did in them (#69).

Revision ID: 0006
Revises: 0005
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

LOG_TABLES = ("messages", "tool_calls", "model_calls")


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # `thread_id` is the conversation of the LangGraph checkpointer (#46). The checkpointer keeps
    # the state the agent continues from; these tables are for the screen and for audits.
    op.execute("""
        CREATE TABLE conversations (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            user_id bigint NOT NULL REFERENCES users (id),
            title text NOT NULL,
            thread_id text NOT NULL UNIQUE,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            archived_at timestamptz
        )
    """)
    op.execute("CREATE INDEX conversations_user ON conversations (user_id, created_at)")
    # Only the title and archiving change: who a conversation belongs to and its thread stay.
    op.execute(f"GRANT SELECT, INSERT, UPDATE (title, archived_at) ON conversations TO {app}")

    # The bodies are redacted before they are stored (SEC-04). `result` is a message a scheduled
    # job left in the conversation (WEB-02).
    op.execute("""
        CREATE TABLE messages (
            id bigint GENERATED ALWAYS AS IDENTITY,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            conversation_id bigint NOT NULL REFERENCES conversations (id),
            user_id bigint NOT NULL REFERENCES users (id),
            role text NOT NULL CHECK (role IN ('user', 'assistant', 'result')),
            content text NOT NULL,
            provider text,
            model text,
            PRIMARY KEY (id, created_at)
        ) PARTITION BY RANGE (created_at)
    """)
    op.execute("CREATE INDEX messages_conversation ON messages (conversation_id, created_at)")
    # A tool call carries the time of its message, as a snapshot's children do, because the
    # message is found by its id and its month.
    op.execute("""
        CREATE TABLE tool_calls (
            id bigint GENERATED ALWAYS AS IDENTITY,
            started_at timestamptz NOT NULL,
            ended_at timestamptz NOT NULL,
            message_id bigint NOT NULL,
            message_at timestamptz NOT NULL,
            conversation_id bigint NOT NULL REFERENCES conversations (id),
            user_id bigint NOT NULL REFERENCES users (id),
            tool text NOT NULL,
            arguments jsonb NOT NULL,
            result text NOT NULL,
            status text NOT NULL CHECK (status IN ('success', 'error')),
            error_kind text NOT NULL,
            PRIMARY KEY (id, started_at),
            FOREIGN KEY (message_id, message_at) REFERENCES messages (id, created_at)
        ) PARTITION BY RANGE (started_at)
    """)
    op.execute("CREATE INDEX tool_calls_conversation ON tool_calls (conversation_id, started_at)")
    # Usage only, never a body. A call outside a conversation, such as classifying a new
    # vulnerability, has no conversation; a summary has no message of its own.
    op.execute("""
        CREATE TABLE model_calls (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL,
            message_id bigint,
            message_at timestamptz,
            conversation_id bigint REFERENCES conversations (id),
            task text NOT NULL
                CHECK (task IN ('chat', 'classify', 'write_check', 'explain', 'summarize')),
            provider text NOT NULL,
            model text NOT NULL,
            effort text,
            input_tokens integer NOT NULL CHECK (input_tokens >= 0),
            output_tokens integer NOT NULL CHECK (output_tokens >= 0),
            duration_ms integer NOT NULL CHECK (duration_ms >= 0),
            outcome text NOT NULL CHECK (outcome IN ('answer', 'refusal', 'error')),
            langsmith_run_id uuid,
            PRIMARY KEY (id, at),
            FOREIGN KEY (message_id, message_at) REFERENCES messages (id, created_at),
            CHECK ((message_id IS NULL) = (message_at IS NULL))
        ) PARTITION BY RANGE (at)
    """)
    op.execute("CREATE INDEX model_calls_conversation ON model_calls (conversation_id, at)")
    for table in LOG_TABLES:
        op.execute(partition_monthly(table))
        op.execute(grant_log(table, app))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    names = ", ".join(f"'{table}'" for table in LOG_TABLES)
    op.execute(f"DELETE FROM partitioned_tables WHERE name IN ({names})")
    for table in (*reversed(LOG_TABLES), "conversations"):
        op.execute(f"DROP TABLE {table}")
