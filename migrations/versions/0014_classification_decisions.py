"""Add the answers administrators set for new vulnerabilities (#65, #64).

Revision ID: 0014
Revises: 0013
"""

from alembic import context, op

from agent.storage import grant_log

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # Each answer an approved administrator set, only added (AGENTS.md): the latest one since
    # the vulnerability was last asked again (classification_reasks) stands over the model's
    # answers. Not partitioned: administrators decide rarely, as with classification_reasks and
    # suppressions. The note is the administrator's own text, kept for the record and never
    # read back by the app (#67).
    op.execute("""
        CREATE TABLE classification_decisions (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            advisory_id text NOT NULL CHECK (advisory_id <> ''),
            triage text NOT NULL
                CHECK (triage IN ('matching_is_enough', 'check_needed', 'no_further_check')),
            note text CHECK (note IS NULL OR btrim(note) <> ''),
            actor_id bigint NOT NULL REFERENCES users (id),
            at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute(
        "CREATE INDEX classification_decisions_advisory"
        " ON classification_decisions (advisory_id, at)"
    )
    op.execute(grant_log("classification_decisions", app))


def downgrade() -> None:
    op.execute("DROP TABLE classification_decisions")
