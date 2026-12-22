from enum import StrEnum


class RunbookCommandKind(StrEnum):
    """What a command of a runbook is for (#61)."""

    UPGRADE = "upgrade"
    VERIFY = "verify"
    ROLLBACK = "rollback"
    REMOVE = "remove"
    RESTART = "restart"
