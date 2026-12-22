"""Add the facts for the checks of CVE-2020-1938 and CVE-2025-24813: what Tomcat uses (CHK-06).

Chosen on 2026-12-22. An entry an administrator already made under the same name stays as it is.
A server is read again at its next scan, as its last snapshot knows nothing of them.

Revision ID: 0038
Revises: 0037
"""

from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None

# name, probe, subject, type, key, choices, reason, root
ENTRIES = [
    (
        "tomcat.ajp_without_secret",
        "tomcat",
        "",
        "boolean",
        "ajp_without_secret",
        [],
        "Whether Tomcat takes AJP on a connector that names no secret",
        False,
    ),
    (
        "tomcat.partial_put_writes",
        "tomcat",
        "",
        "boolean",
        "partial_put_writes",
        [],
        "Whether Tomcat's default servlet takes writes and partial PUTs",
        False,
    ),
]


def upgrade() -> None:
    for name, probe, subject, kind, key, choices, reason, root in ENTRIES:
        op.execute(
            "INSERT INTO facts (name, probe, subject, type, key, choices, many, reason, root,"
            " state, decided_at)"
            f" VALUES ({_text(name)}, {_text(probe)}, {_text(subject)}, {_text(kind)},"
            f" {_text(key)}, ARRAY[{', '.join(map(_text, choices))}]::text[], false,"
            f" {_text(reason)}, {'true' if root else 'false'}, 'accepted', now())"
            " ON CONFLICT (name) DO NOTHING"
        )


def downgrade() -> None:
    # The entry stays, as in 0017.
    pass


def _text(value: str) -> str:
    """A SQL string literal. Every value here is written above, never read from anywhere."""
    return "'" + value.replace("'", "''") + "'"
