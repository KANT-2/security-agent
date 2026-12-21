"""Add facts for checks of known vulnerabilities: sshd, programs and the kernel (CHK-06).

Chosen on 2026-12-21. Entries an administrator already made under the same names stay as they
are. A server is read again at its next scan, as its last snapshot knows nothing of them.

Revision ID: 0028
Revises: 0027
"""

from alembic import op

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None

# name, probe, subject, type, key, many, reason, root
ENTRIES = [
    (
        "sshd.login_grace_time",
        "sshd",
        "",
        "number",
        "logingracetime",
        False,
        "How many seconds a login may take; 0 is no limit",
        True,
    ),
    (
        "sshd.ciphers",
        "sshd",
        "",
        "text",
        "ciphers",
        True,
        "The ciphers SSH offers",
        True,
    ),
    (
        "sshd.macs",
        "sshd",
        "",
        "text",
        "macs",
        True,
        "The message authentication codes SSH offers",
        True,
    ),
    (
        "usr.bin.pkexec.exists",
        "file",
        "/usr/bin/pkexec",
        "boolean",
        "exists",
        False,
        "Whether pkexec is installed",
        False,
    ),
    (
        "usr.bin.pkexec.mode",
        "file",
        "/usr/bin/pkexec",
        "number",
        "mode",
        False,
        "Whether pkexec runs as root for everyone",
        False,
    ),
    (
        "cups_browsed.running",
        "service",
        "cups-browsed",
        "boolean",
        "running",
        False,
        "Whether the server looks for printers on the network",
        False,
    ),
    (
        "etc.hosts_equiv.mode",
        "file",
        "/etc/hosts.equiv",
        "number",
        "mode",
        False,
        "Who may change which hosts log in without a password",
        False,
    ),
    (
        "kernel.unprivileged_userns",
        "kernel",
        "",
        "boolean",
        "unprivileged_userns",
        False,
        "Whether a user without rights can make a user namespace",
        False,
    ),
    (
        "net.ipv4.tcp_sack",
        "kernel",
        "net.ipv4.tcp_sack",
        "number",
        "setting",
        False,
        "Whether TCP selective acknowledgement is on: 0 is off",
        False,
    ),
    (
        "kernel.unprivileged_bpf_disabled",
        "kernel",
        "kernel.unprivileged_bpf_disabled",
        "number",
        "setting",
        False,
        "Whether users without rights may load BPF programs: only 0 lets them",
        False,
    ),
    (
        "kernel.modules",
        "kernel",
        "",
        "text",
        "modules",
        True,
        "The modules in the running kernel, loaded or built in, with _ for -",
        False,
    ),
    (
        "kernel.modules_blocked",
        "kernel",
        "",
        "text",
        "modules_blocked",
        True,
        "The modules modprobe never loads, with _ for -",
        False,
    ),
]


def upgrade() -> None:
    for name, probe, subject, kind, key, many, reason, root in ENTRIES:
        op.execute(
            "INSERT INTO facts (name, probe, subject, type, key, parser, choices, many, reason,"
            " root, state, decided_at)"
            f" VALUES ({_text(name)}, {_text(probe)}, {_text(subject)}, {_text(kind)},"
            f" {_text(key)}, '', ARRAY[]::text[], {'true' if many else 'false'},"
            f" {_text(reason)}, {'true' if root else 'false'}, 'accepted', now())"
            " ON CONFLICT (name) DO NOTHING"
        )


def downgrade() -> None:
    # The entries stay, as in 0017.
    pass


def _text(value: str) -> str:
    """A SQL string literal. Every value here is written above, never read from anywhere."""
    return "'" + value.replace("'", "''") + "'"
