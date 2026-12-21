"""Remember the browsers users got in from, and count their failures apart (WEB-01).

Revision ID: 0023
Revises: 0022
"""

from alembic import context, op

from agent.storage import grant_log

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Only added. Only a hash of each browser's token is kept. A row belongs to a credential, so
    # it no longer counts once the user has a new one.
    op.execute("""
        CREATE TABLE user_browsers (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            credential_id bigint NOT NULL REFERENCES user_credentials (id),
            token_hash bytea NOT NULL UNIQUE,
            added_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            expires_at timestamptz NOT NULL
        )
    """)
    op.execute(grant_log("user_browsers", app))
    # NULL for a browser the user had not got in from, as for every attempt so far.
    op.execute(
        "ALTER TABLE login_attempts ADD COLUMN browser_id bigint REFERENCES user_browsers (id)"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE login_attempts DROP COLUMN browser_id")
    op.execute("DROP TABLE user_browsers")
