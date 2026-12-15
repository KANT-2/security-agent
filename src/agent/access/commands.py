"""The complete list of commands that may run on a server (SEC-01).

All of them only read. Give each a time limit (SEC-03). Arguments come only from the fact catalog and
the server registration, never from checks or the model (CHK-06).
"""

from collections.abc import Iterable

from agent.access.read_command import ReadCommand


def os_release() -> ReadCommand:
    """Read the distribution, its release and the running kernel."""
    raise NotImplementedError


def list_dpkg_packages() -> ReadCommand:
    """List installed deb packages with their version and source package."""
    raise NotImplementedError


def list_rpm_packages() -> ReadCommand:
    """List installed rpm packages with their epoch, version, release and source package."""
    raise NotImplementedError


def list_apk_packages() -> ReadCommand:
    """List installed apk packages with their version and origin."""
    raise NotImplementedError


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
