from enum import StrEnum


class Restart(StrEnum):
    """What has to restart for an upgrade of a package to take effect (#59)."""

    # A kernel: the server reboots.
    REBOOT = "reboot"
    # A server program: its services, as the package table names them.
    SERVICES = "services"
    # A shared library: every service that loaded it. Which ones is not known yet.
    LIBRARY_USERS = "library users"
    # A language package: the application installed at its location.
    APPLICATION = "application"
    # A package the table does not know.
    UNKNOWN = "unknown"
