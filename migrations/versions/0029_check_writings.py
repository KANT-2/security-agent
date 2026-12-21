"""Keep what came of writing checks automatically, when the job ran, and verdicts code asked for.

Revision ID: 0029
Revises: 0028
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Every run of the model that was to write a check for a vulnerability (AGT-05). Only added:
    # the latest one tells whether it is asked again. `needs` are the names of facts it proposed,
    # and one of them in the catalog has it asked again. An error keeps its type, never its
    # message, which may hold a key.
    op.execute("""
        CREATE TABLE check_writings (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            advisory_id text NOT NULL,
            fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
            outcome text NOT NULL CHECK (outcome IN
                ('written', 'facts_missing', 'cannot_tell', 'invalid', 'refusal', 'error')),
            check_name text,
            check_version integer,
            needs text[] NOT NULL DEFAULT '{}',
            reason text NOT NULL DEFAULT '' CHECK (length(reason) <= 2000),
            error_type text,
            caused_by_request boolean NOT NULL DEFAULT false,
            PRIMARY KEY (id, at),
            FOREIGN KEY (check_name, check_version) REFERENCES checks (name, version),
            CHECK ((outcome = 'written') = (check_name IS NOT NULL AND check_version IS NOT NULL)),
            CHECK (outcome = 'facts_missing' OR needs = '{}'),
            CHECK ((outcome = 'error') = (error_type IS NOT NULL)),
            CHECK (outcome = 'error' OR NOT caused_by_request)
        ) PARTITION BY RANGE (at)
    """)
    op.execute(
        "CREATE INDEX check_writings_question ON check_writings (advisory_id, fingerprint, at)"
    )
    op.execute(partition_monthly("check_writings"))
    op.execute(grant_log("check_writings", app))
    # When each run of the job began and how it ended, as scheduled_scan_runs. The latest start
    # tells every web process when the next run is due.
    op.execute("""
        CREATE TABLE classification_runs (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            event text NOT NULL CHECK (event IN ('started', 'finished', 'failed')),
            detail text NOT NULL DEFAULT '',
            PRIMARY KEY (id, at)
        ) PARTITION BY RANGE (at)
    """)
    op.execute("CREATE INDEX classification_runs_event ON classification_runs (event, at)")
    op.execute(partition_monthly("classification_runs"))
    op.execute(grant_log("classification_runs", app))
    op.execute("SELECT agent_ensure_partitions()")
    # Code runs a draft it had written once, for administrators to see. That is not an
    # administrator having seen it, so it does not open the activation (SRV-04, 2026-12-21).
    op.execute("ALTER TABLE check_trials ADD COLUMN by_code boolean NOT NULL DEFAULT false")


def downgrade() -> None:
    op.execute("ALTER TABLE check_trials DROP COLUMN by_code")
    for table in ("classification_runs", "check_writings"):
        op.execute(f"DELETE FROM partitioned_tables WHERE name = '{table}'")
        op.execute(f"DROP TABLE {table}")
