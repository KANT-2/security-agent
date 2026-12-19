"""The first fact catalog: account files, services and ports, and sshd's settings (CHK-06).

Chosen on 2026-12-19. Entries an administrator already made under the same names stay as they
are. Thresholds, such as which modes are safe, belong to the checks, not to the catalog.

Revision ID: 0017
Revises: 0016
"""

from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None

# Files whose owner, group and mode are read. Their contents are never read.
FILES = {
    "etc.passwd": "/etc/passwd",
    "etc.group": "/etc/group",
    "etc.shadow": "/etc/shadow",
    "etc.gshadow": "/etc/gshadow",
    "etc.ssh.sshd_config": "/etc/ssh/sshd_config",
    "etc.crontab": "/etc/crontab",
    "etc.sudoers": "/etc/sudoers",
}

# Ports of services that send passwords in the clear, or need not face the network.
PORTS = {
    "telnet": 23,
    "ftp": 21,
    "rexec": 512,
    "rlogin": 513,
    "rsh": 514,
    "rpcbind": 111,
    "nfs": 2049,
}

# Services read by their state: SNMP answers on UDP, which no port fact reads.
SERVICES = ("vsftpd", "rpcbind", "nfs-server", "snmpd")

PERMIT_ROOT_LOGIN = ["yes", "prohibit-password", "without-password", "forced-commands-only", "no"]

# name, probe, subject, type, key, choices, reason, root
ENTRIES = [
    *(
        entry
        for name, path in FILES.items()
        for entry in (
            (f"{name}.owner", "file", path, "text", "owner", [], f"Who owns {path}", False),
            (f"{name}.group", "file", path, "text", "group", [], f"The group of {path}", False),
            (
                f"{name}.mode",
                "file",
                path,
                "number",
                "mode",
                [],
                f"Who may read or change {path}",
                False,
            ),
        )
    ),
    (
        "etc.hosts_equiv.exists",
        "file",
        "/etc/hosts.equiv",
        "boolean",
        "exists",
        [],
        "Hosts the r services trust without a password",
        False,
    ),
    *(
        (
            f"{name}.port_open",
            "tcp",
            str(port),
            "boolean",
            "open",
            [],
            f"Whether {name} answers on port {port}",
            False,
        )
        for name, port in PORTS.items()
    ),
    (
        "ssh.product",
        "tcp",
        "22",
        "text",
        "product",
        [],
        "The SSH server answering on port 22",
        False,
    ),
    ("ssh.version", "tcp", "22", "version", "version", [], "Its version, from its banner", False),
    *(
        (
            f"{service.replace('-', '_')}.running",
            "service",
            service,
            "boolean",
            "running",
            [],
            f"Whether {service} runs",
            False,
        )
        for service in SERVICES
    ),
    (
        "sshd.permit_root_login",
        "sshd",
        "",
        "choice",
        "permitrootlogin",
        PERMIT_ROOT_LOGIN,
        "Whether root may log in over SSH, and how",
        True,
    ),
    (
        "sshd.password_authentication",
        "sshd",
        "",
        "boolean",
        "passwordauthentication",
        [],
        "Whether SSH accepts passwords",
        True,
    ),
    (
        "sshd.permit_empty_passwords",
        "sshd",
        "",
        "boolean",
        "permitemptypasswords",
        [],
        "Whether SSH accepts empty passwords",
        True,
    ),
    (
        "sshd.max_auth_tries",
        "sshd",
        "",
        "number",
        "maxauthtries",
        [],
        "How many tries a login gets",
        True,
    ),
    (
        "sshd.x11_forwarding",
        "sshd",
        "",
        "boolean",
        "x11forwarding",
        [],
        "Whether SSH forwards X11",
        True,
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
    # The entries stay: snapshots may name them, and an older agent reports a fact of a probe it
    # does not know as one it could not collect.
    pass


def _text(value: str) -> str:
    """A SQL string literal. Every value here is written above, never read from anywhere."""
    return "'" + value.replace("'", "''") + "'"
