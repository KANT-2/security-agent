"""Add the classification history of new vulnerabilities (#65, #66).

Revision ID: 0010
Revises: 0009
"""

from alembic import context, op

from agent.storage import grant_log, partition_monthly

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Every attempt to classify a vulnerability, answered or not. Only added (AGENTS.md): how
    # often the same question failed decides when a person has to look (#66). Each kind keeps
    # only its own column. An error keeps its type, never its message, which may hold a key.
    op.execute("""
        CREATE TABLE classification_attempts (
            id bigint GENERATED ALWAYS AS IDENTITY,
            at timestamptz NOT NULL DEFAULT clock_timestamp(),
            advisory_id text NOT NULL,
            fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
            kind text NOT NULL CHECK (kind IN ('answer', 'invalid', 'refusal', 'error')),
            triage text
                CHECK (triage IN ('matching_is_enough', 'check_needed', 'no_further_check')),
            reason text,
            returned_text text CHECK (length(returned_text) <= 2000),
            refusal_reason text,
            error_type text,
            caused_by_request boolean NOT NULL DEFAULT false,
            PRIMARY KEY (id, at),
            CHECK ((kind = 'answer') = (triage IS NOT NULL)),
            CHECK (kind = 'answer' OR reason IS NULL),
            CHECK ((kind = 'invalid') = (returned_text IS NOT NULL)),
            CHECK ((kind = 'refusal') = (refusal_reason IS NOT NULL)),
            CHECK ((kind = 'error') = (error_type IS NOT NULL)),
            CHECK (kind = 'error' OR NOT caused_by_request)
        ) PARTITION BY RANGE (at)
    """)
    op.execute(
        "CREATE INDEX classification_attempts_question"
        " ON classification_attempts (advisory_id, fingerprint, at)"
    )
    op.execute(partition_monthly("classification_attempts"))
    op.execute(grant_log("classification_attempts", app))

    # When an administrator asked for a vulnerability to be asked again. The history then
    # gives only the attempts after it (12/16 decision on #90).
    op.execute("""
        CREATE TABLE classification_reasks (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            advisory_id text NOT NULL,
            actor_id bigint REFERENCES users (id),
            at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute(
        "CREATE INDEX classification_reasks_advisory ON classification_reasks (advisory_id, at)"
    )
    op.execute(grant_log("classification_reasks", app))
    op.execute("SELECT agent_ensure_partitions()")


def downgrade() -> None:
    op.execute("DELETE FROM partitioned_tables WHERE name = 'classification_attempts'")
    for table in ("classification_reasks", "classification_attempts"):
        op.execute(f"DROP TABLE {table}")
