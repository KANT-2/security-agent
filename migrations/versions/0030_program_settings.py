"""Add facts for checks of known vulnerabilities: what Samba and nginx use (CHK-06).

Chosen on 2026-12-21. Entries an administrator already made under the same names stay as they
are. A server is read again at its next scan, as its last snapshot knows nothing of them.

Revision ID: 0030
Revises: 0029
"""

from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None

# name, probe, subject, type, key, choices, reason, root
ENTRIES = [
    (
        "samba.server_schannel",
        "samba",
        "",
        "choice",
        "server_schannel",
        ["yes", "no", "auto"],
        "Whether Samba takes logins to a domain controller only over a secure channel",
        False,
    ),
    (
        "samba.nt_pipe_support",
        "samba",
        "",
        "boolean",
        "nt_pipe_support",
        [],
        "Whether clients may open named pipes of Samba",
        False,
    ),
    (
        "samba.fruit_default_options",
        "samba",
        "",
        "boolean",
        "fruit_default_options",
        [],
        "Whether a share uses vfs_fruit with its default way to keep Mac metadata",
        False,
    ),
    (
        "nginx.mp4",
        "nginx",
        "",
        "boolean",
        "mp4",
        [],
        "Whether nginx serves files with its mp4 module",
        False,
    ),
    (
        "nginx.http2",
        "nginx",
        "",
        "boolean",
        "http2",
        [],
        "Whether nginx takes HTTP/2 connections",
        False,
    ),
    (
        "nginx.http2_max_concurrent_streams",
        "nginx",
        "",
        "number",
        "http2_max_concurrent_streams",
        [],
        "How many requests at once nginx takes on one HTTP/2 connection",
        False,
    ),
    (
        "nginx.php_unchecked_path_info",
        "nginx",
        "",
        "boolean",
        "php_unchecked_path_info",
        [],
        "Whether nginx hands PHP-FPM a path without looking whether its file is there",
        False,
    ),
]


def upgrade() -> None:
    for name, probe, subject, kind, key, choices, reason, root in ENTRIES:
        op.execute(
            "INSERT INTO facts (name, probe, subject, type, key, parser, choices, many, reason,"
            " root, state, decided_at)"
            f" VALUES ({_text(name)}, {_text(probe)}, {_text(subject)}, {_text(kind)},"
            f" {_text(key)}, '', ARRAY[{', '.join(map(_text, choices))}]::text[], false,"
            f" {_text(reason)}, {'true' if root else 'false'}, 'accepted', now())"
            " ON CONFLICT (name) DO NOTHING"
        )


def downgrade() -> None:
    # The entries stay, as in 0017.
    pass


def _text(value: str) -> str:
    """A SQL string literal. Every value here is written above, never read from anywhere."""
    return "'" + value.replace("'", "''") + "'"
