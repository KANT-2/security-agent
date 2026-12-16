"""Add the tables the LangGraph checkpointer keeps conversations in (#46).

They are the tables of langgraph-checkpoint-postgres 3.3.0 after its own migrations 0 to 9,
written out so this migration stays the same when the library changes. checkpoint_migrations
records that they are there, so the library's setup() finds nothing left to do. The agent never
calls setup(): the app role may not create tables. A library version with more migrations needs
a new migration here, and tests/storage/test_checkpointer.py fails until it has one.

Revision ID: 0004
Revises: 0003
"""

from alembic import context, op

from agent.storage import grant_state

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

LIBRARY_MIGRATIONS = 10


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    op.execute("CREATE TABLE checkpoint_migrations (v integer PRIMARY KEY)")
    op.execute(
        f"INSERT INTO checkpoint_migrations (v) SELECT generate_series(0, {LIBRARY_MIGRATIONS - 1})"
    )

    # One row per step of a conversation. The messages are in checkpoint_blobs.
    op.execute("""
        CREATE TABLE checkpoints (
            thread_id text NOT NULL,
            checkpoint_ns text NOT NULL DEFAULT '',
            checkpoint_id text NOT NULL,
            parent_checkpoint_id text,
            type text,
            checkpoint jsonb NOT NULL,
            metadata jsonb NOT NULL DEFAULT '{}',
            PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
        )
    """)
    op.execute("""
        CREATE TABLE checkpoint_blobs (
            thread_id text NOT NULL,
            checkpoint_ns text NOT NULL DEFAULT '',
            channel text NOT NULL,
            version text NOT NULL,
            type text NOT NULL,
            blob bytea,
            PRIMARY KEY (thread_id, checkpoint_ns, channel, version)
        )
    """)
    op.execute("""
        CREATE TABLE checkpoint_writes (
            thread_id text NOT NULL,
            checkpoint_ns text NOT NULL DEFAULT '',
            checkpoint_id text NOT NULL,
            task_id text NOT NULL,
            idx integer NOT NULL,
            channel text NOT NULL,
            type text,
            blob bytea NOT NULL,
            task_path text NOT NULL DEFAULT '',
            PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)
        )
    """)
    # Conversations are state, not history: the user may delete one, which removes its rows.
    for table in ("checkpoints", "checkpoint_blobs", "checkpoint_writes"):
        op.execute(f"CREATE INDEX {table}_thread_id_idx ON {table} (thread_id)")
        op.execute(grant_state(table, app))


def downgrade() -> None:
    for table in ("checkpoint_writes", "checkpoint_blobs", "checkpoints", "checkpoint_migrations"):
        op.execute(f"DROP TABLE {table}")
