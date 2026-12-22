import re
from collections.abc import Iterable

from agent.access import commands
from agent.servers import Server

# A user name sudo reads as it is. Anything else could change the meaning of the rules.
SUDO_USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")

# Where the administrator puts the rules. The read helper they replace kept its rule here too, so
# putting them in its place takes that rule away.
SUDO_FILE = "/etc/sudoers.d/vuln-agent-read"

# What an argument may hold. sudo matches arguments as a pattern, so `?`, `[` and `\` never
# appear, and `*` is written `\*`, which stands for the character itself: no rule has a wildcard.
# `=` and `:` are written with a backslash too. sudo takes arguments
# for a regular expression only if the first of them begins with `^`, which none does.
_ARGUMENT = re.compile(r"[A-Za-z0-9._+/%=:^{}()*-]+( [A-Za-z0-9._+/%=-]+)*")


def sudo_rules(files: Iterable[str], roots: Iterable[str] = ()) -> list[tuple[str, ...]]:
    """Every command the agent runs as root, as its sudo rule names it (SRV-05).

    sshd's settings (CHK-01), sshd's authentication records (CHK-06), the package lists and names
    of running containers (CHK-07), the names of libraries below each of `roots`, and the attributes
    of each of `files`. Raises ValueError for a file no sudo rule can name. A root none can name is
    left out: the scan account alone searches it.
    """
    rules = [commands.sshd_settings().sudo, commands.sshd_logins().sudo]
    rules += [commands.container_packages(store).sudo for store in commands.CONTAINER_STORES]
    rules += [
        commands.docker_layers().sudo,
        commands.docker_containers().sudo,
        commands.podman_containers().sudo,
        commands.podman_mounts().sudo,
    ]
    rules += [
        commands.root_library_names(root).sudo
        for root in sorted(set(roots))
        if commands.SUDO_PATH.fullmatch(root)
    ]
    rules += [commands.root_file_status(path).sudo for path in sorted(set(files))]
    return rules


def render_sudo_rules(server: Server, files: Iterable[str]) -> str:
    """Render the sudo rules that let the scan account of `server` read as root (SRV-05).

    Nothing is installed on the server (SRV-03): the administrator reviews the rules and puts
    them in SUDO_FILE with visudo. Each rule names one program by its absolute path, with every
    argument, and no wildcard: sudo runs nothing else as root, and the agent cannot change what
    is read. `files` are the files of the fact catalog, whose attributes are read as root when
    the scan account cannot reach them; their contents are never read as root. In the library
    search places of the server, only names are looked for. Of files in containers, grep prints only
    the lines of package names and versions. Raises ValueError for a user name sudo would not read
    as it is, or a file no rule can name.
    """
    if not SUDO_USER.fullmatch(server.user):
        raise ValueError(f"The user of {server.name} cannot be named in a sudo rule")
    lines = [
        f"# What the check account of {server.name} may run as root for vuln-agent (SRV-05).",
        f"# Put these lines in {SUDO_FILE} with `visudo -f {SUDO_FILE}`, as root.",
        "# Each names one program and all its arguments. Delete a line to keep it from being read:",
        "# vuln-agent then reports it as root required. Delete the file to take them all away.",
        # Run without a terminal: the agent's key gets none (SRV-03).
        f"Defaults:{server.user} !requiretty",
    ]
    for rule in sudo_rules(files, server.library_roots):
        lines.append(f"{server.user} ALL=(root) NOPASSWD: {' '.join(map(_word, rule))}")
    return "\n".join(lines) + "\n"


def _word(argument: str) -> str:
    """An argument as sudoers reads it. Raises ValueError for one that cannot be written."""
    if not _ARGUMENT.fullmatch(argument):
        raise ValueError("An argument of a command run as root cannot be named in a sudo rule")
    return argument.replace("=", "\\=").replace(":", "\\:").replace("*", "\\*")
