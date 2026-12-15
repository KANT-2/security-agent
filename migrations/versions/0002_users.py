"""Add users, their sessions, the history of approvals and their answer preferences (#68).

Revision ID: 0002
Revises: 0001
"""

from alembic import context, op

from agent.storage import grant_log, grant_state

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Users are never deleted, so that the history and every "done by" column keep pointing at
    # someone. Disabling replaces deleting. How users sign in is undecided (WEB-01): both columns
    # stay empty until it is.
    op.execute("""
        CREATE TABLE users (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            login text NOT NULL UNIQUE CHECK (login ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
            role text NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
            status text NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'approved', 'disabled')),
            password_hash text,
            sso_subject text UNIQUE,
            created_at timestamptz NOT NULL DEFAULT now(),
            approved_by bigint REFERENCES users (id),
            approved_at timestamptz
        )
    """)
    op.execute(grant_state("users", app, delete=False))

    op.execute("""
        CREATE TABLE user_events (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            user_id bigint NOT NULL REFERENCES users (id),
            action text NOT NULL
                CHECK (action IN ('sign up', 'create admin', 'approve', 'disable', 'role')),
            role text CHECK (role IN ('admin', 'user')),
            actor_id bigint REFERENCES users (id),
            at timestamptz NOT NULL DEFAULT now()
        )
    """)
    op.execute("CREATE INDEX user_events_user ON user_events (user_id, at)")
    op.execute(grant_log("user_events", app))

    # Only a hash of each token is kept, so reading the table does not let anyone sign in.
    op.execute("""
        CREATE TABLE user_sessions (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            user_id bigint NOT NULL REFERENCES users (id),
            token_hash bytea NOT NULL UNIQUE,
            created_at timestamptz NOT NULL DEFAULT now(),
            expires_at timestamptz NOT NULL,
            revoked_at timestamptz
        )
    """)
    op.execute("CREATE INDEX user_sessions_user ON user_sessions (user_id)")
    op.execute(grant_state("user_sessions", app))

    op.execute("""
        CREATE TABLE user_preferences (
            user_id bigint NOT NULL REFERENCES users (id),
            key text NOT NULL CHECK (key ~ '^[a-z][a-z_]{0,31}$'),
            value text NOT NULL CHECK (length(value) <= 64),
            PRIMARY KEY (user_id, key)
        )
    """)
    op.execute(grant_state("user_preferences", app))


def downgrade() -> None:
    for table in ("user_preferences", "user_sessions", "user_events", "users"):
        op.execute(f"DROP TABLE {table}")
