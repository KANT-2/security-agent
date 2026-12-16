"""Add the versions of checks, their examples and where they are active (#57).

Revision ID: 0008
Revises: 0007
"""

from alembic import context, op

from agent.storage import grant_log

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # A version is never changed: saving the same name adds the next version (AGT-04).
    op.execute("""
        CREATE TABLE checks (
            name text NOT NULL CHECK (name <> ''),
            version integer NOT NULL CHECK (version > 0),
            source text NOT NULL,
            author text NOT NULL CHECK (author IN ('admin', 'model')),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            created_by bigint REFERENCES users (id),
            PRIMARY KEY (name, version)
        )
    """)
    op.execute(grant_log("checks", app))
    # Made-up snapshots only, never one from a server (SEC-04).
    op.execute("""
        CREATE TABLE check_examples (
            name text NOT NULL,
            version integer NOT NULL,
            seq integer NOT NULL,
            expected text NOT NULL CHECK (expected IN ('vulnerable', 'ok', 'unknown')),
            snapshot jsonb NOT NULL,
            PRIMARY KEY (name, version, seq),
            FOREIGN KEY (name, version) REFERENCES checks (name, version)
        )
    """)
    op.execute(grant_log("check_examples", app))
    # The state of each version written by the model. One by an administrator has no row here:
    # it is active on every server without being activated (SRV-04).
    op.execute("""
        CREATE TABLE check_activations (
            name text NOT NULL,
            version integer NOT NULL,
            state text NOT NULL CHECK (state IN ('draft', 'active', 'dismissed')),
            -- Last applied to all servers and still active: offered when a server is registered.
            all_servers boolean NOT NULL DEFAULT false CHECK (NOT all_servers OR state = 'active'),
            PRIMARY KEY (name, version),
            FOREIGN KEY (name, version) REFERENCES checks (name, version)
        )
    """)
    # Only the state changes: a row stays with its version.
    op.execute(f"GRANT SELECT, INSERT ON check_activations TO {app}")
    op.execute(f"GRANT UPDATE (state, all_servers) ON check_activations TO {app}")
    # One row per server. "All servers" is the servers registered when it was chosen, never NULL,
    # so a server registered later is not included without the administrator (#38). A row made
    # before the server was registered under its name is about another server and never counts.
    op.execute("""
        CREATE TABLE check_activation_servers (
            name text NOT NULL,
            version integer NOT NULL,
            server text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (name, version, server),
            FOREIGN KEY (name, version) REFERENCES check_activations (name, version)
        )
    """)
    op.execute("CREATE INDEX check_activation_servers_server ON check_activation_servers (server)")
    # Rows are added and removed, never changed.
    op.execute(f"GRANT SELECT, INSERT, DELETE ON check_activation_servers TO {app}")
    # Who changed an activation, and how. `server` is empty for a change that applies everywhere.
    op.execute("""
        CREATE TABLE check_activation_events (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            name text NOT NULL,
            version integer NOT NULL,
            action text NOT NULL CHECK (action IN ('activate', 'activate_all', 'dismiss',
                'deactivate', 'deactivate_all', 'forget')),
            server text,
            actor_id bigint REFERENCES users (id),
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            FOREIGN KEY (name, version) REFERENCES checks (name, version)
        )
    """)
    op.execute(grant_log("check_activation_events", app))


def downgrade() -> None:
    for table in (
        "check_activation_events",
        "check_activation_servers",
        "check_activations",
        "check_examples",
        "checks",
    ):
        op.execute(f"DROP TABLE {table}")
