from enum import StrEnum


class EventKind(StrEnum):
    """What happened that makes vulnerabilities worth looking at again."""

    ADVISORIES_CHANGED = "advisories_changed"
    SCHEDULED_COLLECTION = "scheduled_collection"
    SERVER_CHANGED = "server_changed"
