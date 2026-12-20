"""Keep what users sign in with: a password and an authenticator app, with recovery and setup
codes, and every attempt to sign in (WEB-01).

Revision ID: 0020
Revises: 0019
"""

from alembic import context, op

from agent.storage import grant_log, grant_state, partition_monthly

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None

ACTIONS = "'sign up', 'create admin', 'approve', 'disable', 'role'"


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Sign-in is decided (2026-12-20): a password and a TOTP, kept apart from the user below.
    # Single sign-on was not chosen.
    op.execute("ALTER TABLE users DROP COLUMN password_hash, DROP COLUMN sso_subject")
    op.execute("ALTER TABLE user_events DROP CONSTRAINT user_events_action_check")
    op.execute(
        f"ALTER TABLE user_events ADD CONSTRAINT user_events_action_check"
        f" CHECK (action IN ({ACTIONS}, 'setup code'))"
    )
    # Only added: a user's latest row is in force, and the history tells when it changed and how.
    # The password is an argon2 hash. The TOTP secret is encrypted with a key kept in the data
    # directory, so the database alone does not make codes.
    op.execute("""
        CREATE TABLE user_credentials (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            user_id bigint NOT NULL REFERENCES users (id),
            password_hash text NOT NULL,
            otp_secret bytea NOT NULL,
            via text NOT NULL CHECK (via IN ('sign up', 'setup code')),
            set_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute("CREATE INDEX user_credentials_user ON user_credentials (user_id, id)")
    op.execute(grant_log("user_credentials", app))
    # Ten codes for when the authenticator app is lost, given with each credential and good only
    # while it is in force. Each is used once. Only a hash of each is kept.
    op.execute("""
        CREATE TABLE user_recovery_codes (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            credential_id bigint NOT NULL REFERENCES user_credentials (id),
            code_hash bytea NOT NULL
        )
    """)
    op.execute("CREATE INDEX user_recovery_codes_credential ON user_recovery_codes (credential_id)")
    op.execute(grant_log("user_recovery_codes", app))
    op.execute("""
        CREATE TABLE user_recovery_code_uses (
            code_id bigint PRIMARY KEY REFERENCES user_recovery_codes (id),
            used_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute(grant_log("user_recovery_code_uses", app))
    # A one-time code an administrator, or the command line (created_by NULL), gives a user to set
    # a new password and authenticator app. Only a user's latest one works, once, for a day.
    op.execute("""
        CREATE TABLE user_setup_codes (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            user_id bigint NOT NULL REFERENCES users (id),
            code_hash bytea NOT NULL,
            created_by bigint REFERENCES users (id),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            expires_at timestamptz NOT NULL
        )
    """)
    op.execute("CREATE INDEX user_setup_codes_user ON user_setup_codes (user_id, id)")
    op.execute(grant_log("user_setup_codes", app))
    op.execute("""
        CREATE TABLE user_setup_code_uses (
            code_id bigint PRIMARY KEY REFERENCES user_setup_codes (id),
            used_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute(grant_log("user_setup_code_uses", app))
    # The latest TOTP time step each credential accepted. A code is taken only for a later step,
    # so a code seen once cannot sign in again. One row per credential, moved forward only.
    op.execute("""
        CREATE TABLE user_otp_steps (
            credential_id bigint PRIMARY KEY REFERENCES user_credentials (id),
            step bigint NOT NULL
        )
    """)
    op.execute(grant_state("user_otp_steps", app, delete=False))
    # Every attempt to sign in or set up, with its outcome. Failures for a login name in the last
    # minutes lock it, whether or not such a user exists. `login` is NULL for a name that is not
    # a valid login, which is never stored. Nothing secret is kept here.
    op.execute("""
        CREATE TABLE login_attempts (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            login text,
            user_id bigint REFERENCES users (id),
            outcome text NOT NULL
                CHECK (outcome IN ('signed in', 'set up', 'wrong', 'locked', 'pending', 'disabled')),
            detail text NOT NULL DEFAULT '',
            PRIMARY KEY (id, at)
        ) PARTITION BY RANGE (at)
    """)
    op.execute("CREATE INDEX login_attempts_login ON login_attempts (login, at)")
    op.execute(partition_monthly("login_attempts"))
    op.execute(grant_log("login_attempts", app))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    for table in (
        "login_attempts",
        "user_otp_steps",
        "user_setup_code_uses",
        "user_setup_codes",
        "user_recovery_code_uses",
        "user_recovery_codes",
        "user_credentials",
    ):
        op.execute(f"DROP TABLE {table}")
    op.execute("DELETE FROM partitioned_tables WHERE name = 'login_attempts'")
    op.execute("ALTER TABLE user_events DROP CONSTRAINT user_events_action_check")
    op.execute(
        f"ALTER TABLE user_events ADD CONSTRAINT user_events_action_check CHECK (action IN ({ACTIONS}))"
    )
    op.execute(
        "ALTER TABLE users ADD COLUMN password_hash text, ADD COLUMN sso_subject text UNIQUE"
    )
