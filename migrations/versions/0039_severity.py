"""Keep the severity of findings, and what a severity was lowered from (#39, AGT-04).

Revision ID: 0039
Revises: 0038
"""

from alembic import context, op

revision = "0039"
down_revision = "0038"
branch_labels = None
depends_on = None

SEVERITIES = "('low', 'medium', 'high', 'critical')"


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # NULL for what the data does not rate, and for what no scan has judged since.
    op.execute(f"ALTER TABLE findings ADD COLUMN severity text CHECK (severity IN {SEVERITIES})")
    op.execute(f"GRANT UPDATE (severity) ON findings TO {app}")
    # What the administrator saw it rated as. Lowering stops applying once the data rates it higher
    # than that. Nothing has lowered a severity before this, so there are no rows to fill in.
    op.execute(f"""
        ALTER TABLE suppressions
            ADD COLUMN lowered_from text CHECK (lowered_from IN {SEVERITIES}),
            ADD CONSTRAINT suppressions_lowering CHECK (
                (action = 'downgrade') = (lowered_from IS NOT NULL)
                AND (action = 'suppress'
                    OR (target_kind = 'advisory' AND severity IN {SEVERITIES}
                        AND severity <> lowered_from)))
    """)


def downgrade() -> None:
    op.execute(
        "ALTER TABLE suppressions DROP CONSTRAINT suppressions_lowering, DROP COLUMN lowered_from"
    )
    op.execute("ALTER TABLE findings DROP COLUMN severity")
