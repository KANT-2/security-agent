from enum import StrEnum


class ServerChangeKind(StrEnum):
    """Why a snapshot can no longer be trusted, so the server is collected again (CHK-06)."""

    # Someone logged in after the snapshot was taken, or was still logged in.
    SHELL_LOGIN = "shell login"
    # A package database changed, as automatic security updates change it without a login.
    PACKAGES_CHANGED = "packages changed"
    # The server started again: the running kernel may be another.
    REBOOTED = "rebooted"
    # The fact catalog has an entry the snapshot does not know, accepted since it was taken.
    NEW_FACTS = "new facts"
    # What would tell could not be read, so nothing says the server stayed the same (CHK-04).
    NOT_CONFIRMED = "not confirmed"
