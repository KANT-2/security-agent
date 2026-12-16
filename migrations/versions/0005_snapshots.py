"""Add the fact catalog and the snapshots collected from servers (#56).

Revision ID: 0005
Revises: 0004
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

SNAPSHOT_TABLES = ("snapshots", "snapshot_packages", "snapshot_facts", "snapshot_unknowns")


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Rows are never deleted, so a name is never given to another entry, even after it was
    # rejected: stored snapshots keep meaning what they meant (CHK-06).
    op.execute("""
        CREATE TABLE facts (
            name text PRIMARY KEY
                CHECK (name ~ '^[a-z][a-z0-9_]*(\\.[a-z0-9_]+)*$' AND length(name) <= 64),
            probe text NOT NULL,
            subject text NOT NULL,
            type text NOT NULL CHECK (type IN ('boolean', 'number', 'version', 'choice', 'text')),
            key text NOT NULL,
            parser text NOT NULL,
            choices text[] NOT NULL,
            many boolean NOT NULL,
            reason text NOT NULL,
            root boolean NOT NULL,
            state text NOT NULL CHECK (state IN ('proposed', 'accepted', 'rejected')),
            created_at timestamptz NOT NULL DEFAULT now(),
            created_by bigint REFERENCES users (id),
            decided_at timestamptz,
            decided_by bigint REFERENCES users (id)
        )
    """)
    # The app role may only decide a proposal: what an entry reads and its name stay as written, so
    # stored snapshots keep meaning what they meant, and a decision is not changed afterwards.
    op.execute(
        f"GRANT SELECT, INSERT, UPDATE (state, root, decided_at, decided_by) ON facts TO {app}"
    )
    op.execute("""
        CREATE FUNCTION facts_keep_decisions() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'A decided fact cannot be changed'
                USING ERRCODE = 'insufficient_privilege';
        END
        $$
    """)
    op.execute("""
        CREATE TRIGGER facts_keep_decisions BEFORE UPDATE ON facts
            FOR EACH ROW WHEN (OLD.state <> 'proposed') EXECUTE FUNCTION facts_keep_decisions()
    """)

    # Snapshots are history: only added, split by the month they were collected in. The children
    # carry collected_at too, so each lands in the same month as its snapshot. `seq` keeps the
    # order the collector found things in, so a snapshot reads back exactly as it was saved.
    op.execute("""
        CREATE TABLE snapshots (
            id bigint GENERATED ALWAYS AS IDENTITY,
            collected_at timestamptz NOT NULL,
            server text NOT NULL,
            distro_id text,
            release text,
            label text,
            running_kernel text,
            PRIMARY KEY (id, collected_at)
        ) PARTITION BY RANGE (collected_at)
    """)
    op.execute("CREATE INDEX snapshots_server ON snapshots (server, collected_at)")
    op.execute("""
        CREATE TABLE snapshot_packages (
            snapshot_id bigint NOT NULL,
            collected_at timestamptz NOT NULL,
            seq integer NOT NULL,
            ecosystem text NOT NULL,
            name text NOT NULL,
            version text NOT NULL,
            location text,
            PRIMARY KEY (snapshot_id, collected_at, seq),
            FOREIGN KEY (snapshot_id, collected_at) REFERENCES snapshots (id, collected_at)
        ) PARTITION BY RANGE (collected_at)
    """)
    op.execute("CREATE INDEX snapshot_packages_name ON snapshot_packages (ecosystem, name)")
    # Only values of the shape the catalog promised, never file contents (CHK-06).
    op.execute("""
        CREATE TABLE snapshot_facts (
            snapshot_id bigint NOT NULL,
            collected_at timestamptz NOT NULL,
            fact text NOT NULL,
            value jsonb NOT NULL,
            PRIMARY KEY (snapshot_id, collected_at, fact),
            FOREIGN KEY (snapshot_id, collected_at) REFERENCES snapshots (id, collected_at)
        ) PARTITION BY RANGE (collected_at)
    """)
    # `fact` is set for a fact that could not be read, and empty for a place the inventory could
    # not search.
    op.execute("""
        CREATE TABLE snapshot_unknowns (
            snapshot_id bigint NOT NULL,
            collected_at timestamptz NOT NULL,
            seq integer NOT NULL,
            fact text,
            subject text NOT NULL,
            reason text NOT NULL,
            detail text NOT NULL,
            PRIMARY KEY (snapshot_id, collected_at, seq),
            FOREIGN KEY (snapshot_id, collected_at) REFERENCES snapshots (id, collected_at)
        ) PARTITION BY RANGE (collected_at)
    """)
    for table in SNAPSHOT_TABLES:
        op.execute(partition_monthly(table))
        op.execute(grant_log(table, app))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    names = ", ".join(f"'{table}'" for table in SNAPSHOT_TABLES)
    op.execute(f"DELETE FROM partitioned_tables WHERE name IN ({names})")
    for table in (*reversed(SNAPSHOT_TABLES), "facts"):
        op.execute(f"DROP TABLE {table}")
    op.execute("DROP FUNCTION facts_keep_decisions()")
