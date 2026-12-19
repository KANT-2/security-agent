"""Files that may hold secrets: only their attributes are ever read (CHK-06, SRV-05).

Patterns as fnmatch and the shell's `case` read them: `*` also matches `/`. The fact catalog judges
an entry's path with them, and the read helper judges the real path again on the server.
"""

SECRET_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/ssh/ssh_host_*_key",
    "*/.ssh/id_*",
    "*.key",
    "*.pem",
    "*/.env",
    "*/.env.*",
)
