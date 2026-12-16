from enum import StrEnum


class NotificationItemKind(StrEnum):
    """What a notification told about a server (#58)."""

    FINDING = "finding"
    CHECK = "check"
    # Something that could not be checked, such as an unreachable server (OPS-01).
    UNKNOWN = "unknown"
