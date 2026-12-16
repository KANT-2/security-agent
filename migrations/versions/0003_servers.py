"""Add registered servers and the decisions and uses of root grants (#55).

Revision ID: 0003
Revises: 0002
"""

from alembic import context, op

from agent.storage import grant_log, grant_state, partition_monthly

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # The private key stays in its file (SRV-01): only its path is stored.
    op.execute("""
        CREATE TABLE servers (
            name text PRIMARY KEY CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'),
            address text NOT NULL,
            port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
            account text NOT NULL,
            key_path text NOT NULL,
            host_key text NOT NULL,
            library_roots text[] NOT NULL,
            registered_at timestamptz NOT NULL DEFAULT now(),
            registered_by bigint REFERENCES users (id)
        )
    """)
    op.execute(grant_state("servers", app))

    # Who registered and removed which server. The servers table only holds the present.
    op.execute("""
        CREATE TABLE server_events (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            server text NOT NULL,
            action text NOT NULL CHECK (action IN ('register', 'remove')),
            actor_id bigint REFERENCES users (id),
            at timestamptz NOT NULL DEFAULT now()
        )
    """)
    op.execute(grant_log("server_events", app))

    # Every decision is kept. The one in force is the latest made since the server was
    # registered, so a server registered again under the same name inherits nothing.
    op.execute("""
        CREATE TABLE root_grants (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            server text NOT NULL,
            fact text NOT NULL,
            path text NOT NULL,
            decision text NOT NULL CHECK (decision IN ('once', 'always', 'deny')),
            decided_by bigint REFERENCES users (id),
            decided_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute("CREATE INDEX root_grants_request ON root_grants (server, fact, path, id)")
    op.execute(grant_log("root_grants", app))

    # A row here spends a ONCE decision. The primary key lets only one use spend it, even when
    # two collections ask at the same moment.
    op.execute("""
        CREATE TABLE root_grant_spent (
            grant_id bigint PRIMARY KEY REFERENCES root_grants (id),
            at timestamptz NOT NULL DEFAULT now()
        )
    """)
    op.execute(grant_log("root_grant_spent", app))

    op.execute("""
        CREATE TABLE root_grant_uses (
            id bigint GENERATED ALWAYS AS IDENTITY,
            used_at timestamptz NOT NULL DEFAULT now(),
            grant_id bigint REFERENCES root_grants (id),
            server text NOT NULL,
            fact text NOT NULL,
            path text NOT NULL,
            scheduled boolean NOT NULL,
            allowed boolean NOT NULL,
            PRIMARY KEY (id, used_at)
        ) PARTITION BY RANGE (used_at)
    """)
    op.execute(partition_monthly("root_grant_uses"))
    op.execute(grant_log("root_grant_uses", app))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    op.execute("DELETE FROM partitioned_tables WHERE name = 'root_grant_uses'")
    for table in (
        "root_grant_uses",
        "root_grant_spent",
        "root_grants",
        "server_events",
        "servers",
    ):
        op.execute(f"DROP TABLE {table}")
