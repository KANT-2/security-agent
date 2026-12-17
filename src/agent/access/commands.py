"""The complete list of commands that may run on a server (SEC-01).

All of them only read. Give each a time limit (SEC-03). Arguments come only from the fact catalog and
the server registration, never from checks or the model (CHK-06).
"""

from collections.abc import Iterable

from agent.access.read_command import ReadCommand

# The time limit of reading the operating system, which the connection test also runs (SEC-03).
OS_RELEASE_TIMEOUT_SECONDS = 10.0

# The time limit of listing the installed packages. rpm can be slow when another rpm process holds
# its database (SEC-03).
PACKAGES_TIMEOUT_SECONDS = 60.0


def os_release() -> ReadCommand:
    """Read the distribution, its release and the running kernel.

    The kernel is on the first line and os-release follows, from /usr/lib where /etc has none.
    The script is fixed: no value is put into it.
    """
    script = "uname -r && { cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release; }"
    return ReadCommand(("sh", "-c", script), OS_RELEASE_TIMEOUT_SECONDS)


def list_dpkg_packages() -> ReadCommand:
    """List installed deb packages with their version and source package.

    One line a package: status, name, version, source and source version, separated by tabs.
    """
    fields = "${Status}\t${Package}\t${Version}\t${source:Package}\t${source:Version}"
    return ReadCommand(
        ("dpkg-query", "--show", f"--showformat={fields}\\n"), PACKAGES_TIMEOUT_SECONDS
    )


def list_rpm_packages() -> ReadCommand:
    """List installed rpm packages with their epoch, version, release and source package.

    One line a package: name, epoch, version, release, architecture and source rpm, separated by
    tabs.
    """
    fields = "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}"
    return ReadCommand(
        ("rpm", "--query", "--all", f"--queryformat={fields}\\n"), PACKAGES_TIMEOUT_SECONDS
    )


def list_apk_packages() -> ReadCommand:
    """List installed apk packages with their version and origin.

    Reads the lines of the apk database that name a package (P:), its version (V:) and its origin
    (o:), without starting apk.
    """
    return ReadCommand(("grep", "-E", "^[PVo]:", "/lib/apk/db/installed"), PACKAGES_TIMEOUT_SECONDS)


def find_python_packages(roots: Iterable[str]) -> ReadCommand:
    """Read the METADATA files of installed Python packages below the roots.

    Run at low priority, skip network drives and never start python or pip (VUL-03).
    """
    raise NotImplementedError


def find_npm_packages(roots: Iterable[str]) -> ReadCommand:
    """Read the package.json files inside node_modules below the roots.

    Run at low priority, skip network drives and never start node or npm (VUL-03).
    """
    raise NotImplementedError


def file_status(path: str) -> ReadCommand:
    """Read the type, owner, group and mode of a file."""
    raise NotImplementedError


def read_file(path: str) -> ReadCommand:
    """Read a file. Its contents must not leave the probe that parses it (CHK-06)."""
    raise NotImplementedError


def service_status(name: str) -> ReadCommand:
    """Read whether a service is running, for systemd and OpenRC."""
    raise NotImplementedError
