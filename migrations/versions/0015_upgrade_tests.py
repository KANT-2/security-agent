"""Add the simulated upgrades of fixed versions (#60).

Revision ID: 0015
Revises: 0014
"""

from alembic import context, op

from agent.storage import grant_log

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # One simulation per package version of a release, used again for every server that needs
    # it. Only added: a test is not changed afterwards. Not partitioned: it grows with the
    # versions fixed, not with time. Unknown simulations are not kept, so a test environment set
    # up later runs them.
    op.execute("""
        CREATE TABLE upgrade_tests (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            ecosystem text NOT NULL CHECK (ecosystem <> ''),
            package text NOT NULL CHECK (package <> ''),
            version text NOT NULL CHECK (version <> ''),
            outcome text NOT NULL CHECK (outcome IN ('passed', 'failed')),
            installed text[] NOT NULL,
            upgraded text[] NOT NULL,
            removed text[] NOT NULL,
            reason text NOT NULL,
            image text NOT NULL CHECK (image <> ''),
            tested_at timestamptz NOT NULL,
            UNIQUE (ecosystem, package, version)
        )
    """)
    op.execute(grant_log("upgrade_tests", app))


def downgrade() -> None:
    op.execute("DROP TABLE upgrade_tests")
