"""Add what administrators saw of a check on a server before activating it (SRV-04).

Revision ID: 0027
Revises: 0026
"""

from alembic import context, op

from agent.storage import grant_log

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # A draft is activated only once an administrator saw its verdict on a server. Drafts saved
    # before have none, so they are tried first too; versions already active stay so.
    op.execute("""
        CREATE TABLE check_trials (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            name text NOT NULL,
            version integer NOT NULL,
            server text NOT NULL,
            status text NOT NULL CHECK (status IN ('vulnerable', 'ok', 'unknown')),
            detail text NOT NULL,
            unknown_subject text,
            unknown_reason text,
            unknown_detail text,
            applies boolean NOT NULL,
            collected_at timestamptz NOT NULL,
            actor_id bigint REFERENCES users (id),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            FOREIGN KEY (name, version) REFERENCES checks (name, version)
        )
    """)
    op.execute("CREATE INDEX check_trials_version ON check_trials (name, version, server)")
    op.execute(grant_log("check_trials", app))


def downgrade() -> None:
    op.execute("DROP TABLE check_trials")
