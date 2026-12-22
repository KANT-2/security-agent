"""Keep binary package names, and upgrade tests made together with them (#209).

Revision ID: 0041
Revises: 0040
"""

from alembic import op

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A list of [source, name, version], or NULL if they were not read. One value and not rows:
    # they are only ever read together, for one server's upgrade tests.
    op.execute("ALTER TABLE snapshots ADD COLUMN binaries jsonb")
    # `alongside` is a digest of the server's packages a test was made together with, or empty for
    # a new system of the release. `left_out` are those the repositories do not have.
    op.execute(
        "ALTER TABLE upgrade_tests ADD COLUMN alongside text NOT NULL DEFAULT '',"
        " ADD COLUMN left_out text[] NOT NULL DEFAULT '{}',"
        " DROP CONSTRAINT upgrade_tests_ecosystem_package_version_key,"
        " ADD CONSTRAINT upgrade_tests_target UNIQUE (ecosystem, package, version, alongside)"
    )


def downgrade() -> None:
    op.execute("DELETE FROM upgrade_tests WHERE alongside <> ''")
    op.execute(
        "ALTER TABLE upgrade_tests DROP CONSTRAINT upgrade_tests_target,"
        " DROP COLUMN alongside, DROP COLUMN left_out,"
        " ADD CONSTRAINT upgrade_tests_ecosystem_package_version_key"
        " UNIQUE (ecosystem, package, version)"
    )
    op.execute("ALTER TABLE snapshots DROP COLUMN binaries")
