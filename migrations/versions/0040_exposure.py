"""Read which services run, and keep whether what a finding is in runs on the server (#99, CHK-06).

Revision ID: 0040
Revises: 0039
"""

from alembic import context, op

revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None

# As in 0028: name, probe, subject, type, key, whether it is a list, reason, whether root reads it.
ENTRIES = [
    (
        "services.running",
        "service",
        "",
        "text",
        "all_running",
        True,
        "The systemd services and sockets that are active, by name without what follows @",
        False,
    ),
]


def upgrade() -> None:
    app = context.config.attributes["app_role"]
    # NULL where the snapshot or the data could not tell. The names are the modules or services.
    op.execute(
        "ALTER TABLE findings ADD COLUMN exposure text, ADD COLUMN exposure_names text[],"
        " ADD CONSTRAINT findings_exposure CHECK ((exposure IS NULL) = (exposure_names IS NULL))"
    )
    op.execute(f"GRANT UPDATE (exposure, exposure_names) ON findings TO {app}")
    for name, probe, subject, kind, key, many, reason, root in ENTRIES:
        op.execute(
            "INSERT INTO facts (name, probe, subject, type, key, choices, many, reason, root,"
            " state, decided_at)"
            f" VALUES ({_text(name)}, {_text(probe)}, {_text(subject)}, {_text(kind)},"
            f" {_text(key)}, ARRAY[]::text[], {'true' if many else 'false'},"
            f" {_text(reason)}, {'true' if root else 'false'}, 'accepted', now())"
            " ON CONFLICT (name) DO NOTHING"
        )


def downgrade() -> None:
    # The entry stays, as in 0017.
    op.execute("ALTER TABLE findings DROP COLUMN exposure, DROP COLUMN exposure_names")


def _text(value: str) -> str:
    """A SQL string literal. Every value here is written above, never read from anywhere."""
    return "'" + value.replace("'", "''") + "'"
